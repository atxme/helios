---
task: AUD-01
batch: B04b
repo_sha: 734c54966d511662d9882f9c9204e8406c283b22   # tête de campagne au début du lot (branche formal-v5/aud-01-b04b, créée à ce SHA, arbre propre) ; contrat lu à la baseline_revision fced071d8946c6a9c04ce050b06a9d36b11aafc3, inchangé à la tête
inputs:
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lignes 1-337 et 2622-3145 lues en entier, par tranches d'environ 200 lignes
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md (identique à HEAD:)
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # sections Obligations (l. ~202-313) et Traçabilité et verdict attendu seules
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/audit/aud-01/README.md   # §1, §5, §6, §8
    git_blob_or_sha256: b69d5b85556468f60831c3da136d22ec8d517e23
  - path: formal/specification/audit/aud-01/README-11-15.md   # encadré de statut, §4, §6, §9
    git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d
  - path: formal/specification/audit/aud-01/REVIEW-B03.md   # avis final
    git_blob_or_sha256: dee3482d0d18250c40ba4b670b1fc80d73789275
  - path: formal/specification/audit/aud-01/REVIEW-B04a.md   # avis final et contre-revue
    git_blob_or_sha256: 7d524e9ea981068c0b4f4600cb7042f09f3503f9
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml   # format (60 premières lignes) et ids cités en notes
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml   # format et ids cités en notes
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/check_index.py   # version de départ ; modifiée par ce lot (voir §9)
    git_blob_or_sha256: 974922c54c0b4ee8ecfd76f55cebb5f906ab8003
  - path: formal/specification/audit/aud-01/REVIEW-B04b.md   # revue indépendante de ce lot, lue en entier (corrections : §12)
    git_blob_or_sha256: 07160f4c785bef3e9966b8624c4111cc396b801f
  - path: formal/TASK-REGISTRY.yaml   # baseline_revision
    git_blob_or_sha256: 3ad9f8f004967cebb5e311cfdd704623ffa147db
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-01/check_index.py formal/specification/audit/aud-01/clauses-16-22.yaml formal/specification/audit/aud-01/clauses-00.yaml
bounds: n/a (lecture intégrale et manuelle des lignes 2622-3145 puis 1-337 du contrat par tranches d'environ 200 lignes ; aucun outil de preuve, aucun build ; auto-contrôle : graine 5021, 60 entrées tirées plus les 56 entrées de §17 et les 69 de §21)
verdict: ouverte
limits: >-
  Inventaire de la dernière partie : §16 à §22 (lignes 2622-3145) et lignes 1-337 (préambule de statut et d'historique, §0) ; première lecture par le producteur, aucune revue indépendante à ce jour.
  Le contrôle mécanique garantit l'exactitude des ancres et des citations, pas l'exhaustivité ni la fidélité des résumés.
  Auto-contrôle par échantillon : 185 entrées sur 605 relues contre le contrat ; les autres n'ont subi que le script, deux contrôles de jetons (backticks, nombres, mots de rang ; mots du résumé absents des lignes) et le contrôle des ids cités en notes.
  Rattachements aux obligations : propositions non validées. `ROTATION-CERTIFICATS.md`, `TESTING.md`, les ADR, `AGENTS.md`, `OPERATOR-TOOLING.md` et le code Rust non lus ; les équivalents cités en notes sont des ids de l'index (1 à 22), non une analyse du code.
  Corrigé après la revue indépendante REVIEW-B04b.md (« accepté sous corrections ») : voir §12 ; les corrections n'ont pas été re-vérifiées par le relecteur.
  Reprise possible : relecture par échantillonnage par un relecteur distinct ; puis consolidation AUD-01 (trois fichiers de clauses existent désormais pour tout le contrat).
reviewer: à désigner (relecteur indépendant, distinct du producteur Claude Sonnet 5.5)
artifacts: n/a (aucun artefact hors Git)
---

**Réserves pour tout lot aval** (reprises de `README.md` §1 et de `README-11-15.md`, à appliquer aussi à ce lot). Ne jamais filtrer sur `must` seul : une entrée `is` de `kind` `parameter`, `format`, `definition`, `state`, `ordering` ou `rationale-only` peut porter une valeur ou un comportement contractuel ; en particulier les clauses de `clauses-00.yaml` (préambule et §0) sont classées `rationale-only` quand elles déclarent un état d'implémentation, mais certaines énoncent aussi un comportement (voir le champ `note`, qui dit chaque fois si l'énoncé a un équivalent dans §1 à §22). Le champ `obligations` reste une proposition. Les lignes de §17.1 sont des revendications (`security-claim`, `is`) : elles ne disent pas que la propriété est établie.

# AUD-01 / B04b : index des clauses du contrat v5, §16 à §22 et lignes 1 à 337

Fichiers : `clauses-16-22.yaml` (partie A : §16 à §22), `clauses-00.yaml` (partie B : préambule de statut et d'historique, section `P`, lignes 1-247, et §0, lignes 248-337), ce `README-16-22.md`, et `check_index.py` (modifié au minimum, voir §9). Source : `docs/specification/NEGOCIATION-DE-CLE-V5.md` à la baseline `fced071d` (3145 lignes) ; périmètre lu intégralement et dans l'ordre : lignes 2622 à 3145 (§16 à §22), puis lignes 1 à 337. Toutes les ancres sont celles de la baseline. Avec ce lot, les trois fichiers de clauses (`clauses-01-10.yaml`, `clauses-11-15.yaml`, `clauses-16-22.yaml` plus `clauses-00.yaml`) couvrent la totalité du contrat ; l'inventaire reste à réviser par un relecteur distinct (aucune revue indépendante de ce lot).

## 1. Conventions de ce lot

Format, champs, règle de modalité et lecture de `must` / `is` : identiques à `README.md` §1 (en particulier §1.5) et à `README-11-15.md` §1. Précisions propres à ce lot :

1. Ids : `C-<section>-<nn>` comme avant (`C-16-01`, `C-17.1-05`, `C-20.1-40`). Le préambule (lignes 1-247, sans titre numéroté) porte la section `P` et les ids `C-P-nn` ; la section 0 (lignes 248-337) porte la section `0` et les ids `C-00-nn`. Le fichier est trié par début de ligne : les ids hors ordre dans un fichier suivent l'ordre de saisie. La section `20` est scindée en `20` (chapeau, lignes 2815-2816), `20.0`, `20.1`, `20.2`.
2. §17.1 : chaque ligne du tableau est une clause `security-claim` / `is` dont la `quote` est la ligne du tableau (sans les marques de gras) ; le `summary` reprend la colonne « Propriété » et la colonne « Mécanisme » mot pour mot (vérifié par un contrôle exécuté sur les 32 lignes). La propriété, le mécanisme et la condition portée par la ligne (« avant toute pose », « puis certificat et signature… », ou « aucune dans la ligne ») sont relevés séparément au début de la `note`, suivis des ids du corps qui portent le mécanisme. Les 16 lignes en gras sont signalées en `note` (« absente ou partielle en v4 », l. 2690). §17.3 : chaque non-revendication est une clause `security-claim` / `is` dont le résumé commence par « Le protocole ne prétend pas… » ; les phrases qui mêlent une non-revendication et une partie positive sont scindées (C-17.3-07/-08 ; C-17.3-11 à -13) ; les revendications positives de la même phrase gardent « Le protocole empêche… », « Le protocole borne… ».
3. §20 : les puces de §20.1 (WSL2) et de §20.2 (machines cibles) sont des clauses `requirement` / `must`, car le chapeau exige les essais avant toute déclaration d'implémentation (C-20-02, C-20.0-11) ; le résumé commence par « Essai WSL2 : » ou « Essai sur machines cibles : » pour garder la distinction. Une puce qui énumère plusieurs essais ou critères est scindée (un seuil chiffré par clause : 128 connexions, 2^20 appels, 150 s, 300 s, 80 %, 100 Gio, 24 h, 4896 octets, 35 s, cinq minutes, trois minutes, 32 Kio, 1200 octets…). Quand une puce est scindée, l'intervalle `lines` de chaque clause part de la première ligne de la puce seulement si le sujet ou une borne n'est que dans la tête de puce ; sinon il reste serré. Les intervalles qui englobent d'autres clauses portent la `note` « Intervalle partagé avec <ids> » (la `quote` reste sur la ligne qui porte l'énoncé ; voir §12). Les énoncés qui ne sont pas des essais (« V1 est levé comme préalable », décision du 24 octobre 2026) sont des `definition` / `is`.
4. §21 : chaque limite connue est une clause `assumption` / `is` (ou `rationale-only` / `is` pour les déclarations d'état : C-21-30 à -32, C-21-63, C-21-64), dont la `note` dit « Restreint : … » et « Levée dite par le texte : … ». Les phrases d'une limite qui portent une autre exigence ou un autre constat (pourquoi, ce qui la lèverait, énoncés normatifs enchâssés comme « Aucun second QUIC public n'est ouvert en repli », « aucun chiffre d'interruption ne doit être cité ») sont des clauses distinctes (`rationale-only`, `definition`, `requirement`, `prohibition`). Le tableau du §6 récapitule, pour les 13 limites, ce qui est restreint, le pourquoi et la levée.
5. §22 : une clause `definition` / `is` par ligne du tableau (19 lignes) ; quand la ligne dépasse 200 caractères, la `quote` est la cellule « Responsabilité v5 » (la cellule du composant reste dans `lines`). Le `summary` reprend le composant et la responsabilité.
6. §16 : une clause par ligne du tableau (`requirement` / `must`, acteur déduit du texte ou, à défaut, noté en `note`) et une par règle ; « Une dérivation automatique de `Clone` … est un défaut » est `definition` / `is` (aucun mot d'obligation).
7. Préambule et §0 (partie B) : n'y sont relevés que (a) les énoncés qui contraignent un comportement, fixent une valeur ou revendiquent une propriété, et (b) les déclarations d'état d'implémentation (« corrigé », « limite connue », « en place », « à exécuter »), en `rationale-only` / `is` avec `note` « état d'implémentation déclaré au <date> » (« non daté » quand ni la phrase ni son bloc ne portent de date ; la date de l'en-tête « Date de la note » 2026-08-09, l. 231, n'est jamais attribuée à une déclaration : elle est antérieure à des amendements du 2026-10-27 et du 15 novembre 2026 ; une date n'est écrite que si le texte la porte, avec sa ligne). Après la revue B04b, toute phrase des lignes 3 à 227 qui rapporte ce qui a été corrigé, livré, choisi ou mis en place est `rationale-only` / `is`, y compris sous l'intitulé « Choix d'implémentation que ce texte ne fixait pas » (l. 131) ; une `note` « Reclassé après revue B04b » le dit et signale le doute quand la phrase est au présent prescriptif. Toute entrée de la partie B porte en `note` soit « équivalent dans §1 à §22 : <ids> » (recherche dans les trois fichiers d'index et dans ce lot), soit « n'existe que dans le préambule » / « n'existe que dans §0 » ; « équivalent partiel » signale un équivalent qui ne couvre qu'une partie de l'énoncé (voir §8). Les 20 lignes du tableau de §0 et les constats A à F et G à N sont indexés ligne par ligne (« Ligne N du tableau de §0 », « Constat X ») ; les verdicts (« fondé », « non fondé ») et les descriptions des défauts v4 sont de l'historique, non relevés.
8. Les modalités suivent `README.md` §1.5 : `security-claim` toujours `is` ; `prohibition` toujours `must-not` ; aucune `requirement` en `is` ; une négation prescriptive mêlée à une partie positive est scindée (C-P-40/-41 ; C-P-96/-97 ; C-19-06/-07, -10/-11, -13/-14). En cas de doute, la modalité la plus faible est retenue et la `note` le dit (par exemple C-16-14 ; C-17.2-06/-07/-08 ; C-17.3-08 ; C-21-69 ; C-20.0-09).
9. Aucun rang n'est écrit que le texte ne porte pas. Les rangs « Étape N » de §18 sont ceux de la liste numérotée (« Procédure, dans cet ordre ») ; les ordres intra-étape ne sont écrits que là où « puis » les porte (C-18-20, C-18-26, C-18-35, C-19-09, C-20.1-88, C-20.2-43, C-P-78) ; les actions conjointes sans « puis » (étape 3 ; étape 4 ; étape 2, « rapatrier » et « vérifier ») restent sans ordre entre elles.
10. `refs` : renvois `§N` littéralement présents dans les lignes (calcul mécanique). Deux renvois visent un autre document que le contrat, bien que le champ les reprenne : « §14 de la spécification dédiée » (C-20.1-97, l. 2955, `ROTATION-CERTIFICATS.md`) et « le §12.5 » de C-21-65 (l. 3109, spécification de rotation) ; leurs `note` le disent.
11. Les `note` citent des ids existants ; contrôle exécuté sur les quatre fichiers (aucun id inexistant ; aucun joker « C-xx-* » : les familles sont citées par plages). Le YAML a été produit par un générateur local non versionné à partir d'une saisie manuelle ; seul le YAML fait foi.

## 2. Statistiques (sorties du script, telles quelles)

Fichier `clauses-16-22.yaml` :

```text
clauses: 385
by section: 16=17, 17.1=33, 17.2=10, 17.3=13, 18=39, 19=23, 20=2, 20.0=11, 20.1=102, 20.2=44, 21=69, 22=22
by kind: assumption=19, definition=76, error=5, format=1, ordering=7, prohibition=24, rationale-only=20, requirement=181, security-claim=50, state=2
quotes under 30 chars (entire short line): 2
scope lines 2622-3145: non-blank covered 442/463 = 95.5%
uncovered ranges over 25 lines: none
WARN C-17.3-07: no significant summary word found in lines 2721-2722
warnings: 1
errors: 0
```

Fichier `clauses-00.yaml` :

```text
clauses: 220
by section: P=161, 0=59
by kind: definition=23, error=2, format=1, ordering=1, parameter=3, prohibition=2, rationale-only=161, requirement=24, security-claim=3
quotes under 30 chars (entire short line): 2
scope lines 1-337: non-blank covered 258/315 = 81.9%
uncovered ranges over 25 lines: none
warnings: 0
errors: 0
```

Répertoire entier (`check_index.py` sans argument ; les quatre fichiers ; code de sortie 0) :

```text
clauses: 1787
by section: P=161, 0=59, 1=31, 2.1=8, 2.2=8, 3.1=1, 3.2=4, 3.3=9, 3.4=38, 4.1=39, 4.2=17, 4.3=39, 4.4=10, 4.5=46, 5.1=4, 5.2=8, 5.3=17, 6.1=23, 6.2=4, 7.1=24, 7.2=18, 7.3=2, 7.4=3, 7.5=46, 7.6=24, 8=33, 8.1=3, 8.2=3, 8.3=2, 8.4=7, 9=6, 9.1=19, 9.2=10, 10=11, 10.1=4, 10.2=14, 11=3, 11.1=49, 11.2=34, 11.3=14, 11.4=10, 11.5=30, 12.1=31, 12.2=46, 12.3=102, 12.4=32, 12.5=33, 13=95, 14=25, 15.1=13, 15.2=89, 15.3=23, 15.4=18, 16=17, 17.1=33, 17.2=10, 17.3=13, 18=39, 19=23, 20=2, 20.0=11, 20.1=102, 20.2=44, 21=69, 22=22
by kind: assumption=33, definition=238, error=62, format=119, ordering=113, parameter=107, prohibition=144, rationale-only=241, requirement=550, security-claim=118, state=62
quotes under 30 chars (entire short line): 34
scope lines 1-3145: non-blank covered 2394/2630 = 91.0%
uncovered ranges over 25 lines: none
WARN C-10.1-01: no significant summary word found in lines 1458-1458
WARN C-15.2-10: no significant summary word found in lines 2423-2423
WARN C-17.3-07: no significant summary word found in lines 2721-2722
warnings: 3
errors: 0
```

Avertissements. C-17.3-07 : faux positif (aucun mot de cinq lettres du résumé « Le protocole ne prétend pas révoquer par CRL ni OCSP » n'est repris tel quel dans la ligne, qui dit « Il ne révoque pas par CRL ni OCSP » ; le verbe est « révoque », non « révoquer »). C-10.1-01 et C-15.2-10 : faux positifs déjà documentés (`README.md` §8, `README-11-15.md` §2). Le contrôle de la partie B ne produit aucun avertissement (le seul de la première version, sur une puce de la liste « en place », a disparu quand l'intervalle de ces puces a été élargi à la tête de la phrase).

Couples (kind, modality) du lot : `clauses-16-22.yaml` : requirement/must 180, definition/is 76, security-claim/is 50, prohibition/must-not 24, rationale-only/is 20, assumption/is 19, ordering/must 7, error/must 5, state/is 2, format/is 1, requirement/may 1 ; `clauses-00.yaml` : rationale-only/is 161, requirement/must 24, definition/is 23, security-claim/is 3, parameter/is 3, prohibition/must-not 2, error/is 1, error/must 1, ordering/must 1, format/is 1.

## 3. Lignes sans clause et justification

**Partie A (§16 à §22).** Aucune plage de plus de 25 lignes consécutives n'est non couverte. Les 21 lignes non vides non couvertes sont des titres et des en-têtes de tableaux, sans contenu normatif propre :

- titres de section et de sous-section : 2622, 2651, 2653, 2692, 2709, 2729, 2779, 2813, 2818, 2839, 2968, 3020, 3117 ;
- en-têtes et séparateurs de tableaux : 2628-2629, 2655-2656, 2787-2788, 3122-3123.

Le tableau de verrous de §20.0 (l. 2824-2825) est couvert (intervalle des deux clauses du verrou). Les blocs de code et diagrammes n'existent pas dans §16 à §22 ; chaque ligne des tableaux de §16, §17.1, §19, §20.0 et §22 est une clause.

**Partie B (lignes 1 à 337).** Aucune plage de plus de 25 lignes consécutives n'est non couverte non plus ; la partie B est de l'historique et de la justification, et une plage d'historique pur est justifiée ici, non comblée. Les 57 lignes non vides non couvertes (sur 315) sont :

- titres, en-têtes et séparateurs de tableaux, titres du bloc de limites (l. 71) et de l'amendement du 2026-10-18 (l. 177, dont le contenu est couvert par les lignes suivantes) : 1, 71, 177, 248, 254-255, 281, 287-288, 304, 321, 327-328 ;
- lignes réduites à « > » (séparateurs du bloc cité de l'historique) : 10, 15, 39, 49, 56, 70, 72, 98, 110, 120, 132, 155, 158, 176, 195, 202, 221 ;
- historique pur d'un défaut de la v4 ou d'une rédaction antérieure, sans énoncé v5 propre (les corrections elles-mêmes sont inventoriées : C-P-05 à C-P-29) : 14-20, 26-30, 42-44, 54-56, 283-285, 296, 306, 323-325. Il s'agit de la description du défaut de la génération non réservée (l. 14-20, amorce « leur tour : » comprise), du défaut de l'échéance absolue (l. 26-30), de la course du `release` (l. 42-44), du renvoi « d'où la priorité 2 du §11.1 telle qu'elle est écrite aujourd'hui » (l. 54-56), de l'introduction de la seconde revue (l. 283-285), du verdict du constat C (l. 296), de l'ouverture de la revue du canal de libération (l. 306) et de l'ouverture de la revue amont (l. 323-325) ;
- renvois sans énoncé propre : 103, 116 (liens vers `§7.6` et `OPERATOR-TOOLING.md`) ;
- amorce de liste : 131-132 (« Choix d'implémentation que ce texte ne fixait pas : ») ;

Les verdicts du tableau de la seconde revue (« fondé », « non fondé », « fondé sur le fait, pas sur le remède ») et les descriptions des défauts v4 des colonnes « Défaut v4 » / « Constat » sont des lignes couvertes par l'intervalle de la ligne de tableau (ligne = clause) mais non résumées : l'index ne retient que la colonne « Traitement ». La couverture par ligne est gonflée par les intervalles qui se chevauchent et par l'élargissement des puces (§1 point 3) ; elle ne dit rien de l'exhaustivité d'une ligne dense.

## 4. Ambiguïtés, valeurs divergentes et tensions (sans arbitrage)

Matière pour AUD-04/05. Les ids renvoient à `clauses-16-22.yaml` (`C-16` à `C-22`), `clauses-00.yaml` (`C-P`, `C-00`) ou aux fichiers de B03 et B04a (`C-01` à `C-15`) ; les lignes sont celles du contrat à la baseline. Les points de B03 et B04a (README.md §4, README-11-15.md §4) sont cités par leur numéro.

**§16 Hygiène mémoire**

1. Mêmes secrets, deux lignes : C-16-10 (l. 2636, « PSK statique chargé en mémoire », effacé à l'arrêt du processus) et C-16-11 (l. 2637, « clé HMAC de l'engagement PSK statique », effacée après calcul). La clé de l'HMAC est le `static_psk` (C-09.1-09) et le slot reçoit la valeur configurée telle quelle (C-09.1-13) : la distinction entre la copie de calcul et le PSK chargé n'est pas dite ; le processus (gateway ou Orion) n'est nommé dans aucune des deux lignes.
2. Ensemble de moments d'effacement du PSK négocié côté Orion : C-16-07 (l. 2633) en liste trois (déconnexion, remplacement, désinstallation) ; C-12.2-12 et C-12.2-16 disent « PSK zéroïsé côté Orion » pour le `release` signé reçu et pour l'échéance, qui n'y figurent pas ; C-12.2-14, -15, -17 n'indiquent aucun effet côté Orion (PSK conservé après redémarrage, C-12.5-08).
3. « Au retrait du slot, quelle qu'en soit la cause » (C-16-08, l. 2634) : C-12.2-12 à -17 disent « slot vidé » ou « écrasé » sans le mot « zéroïsé » côté gateway (sauf C-12.4-07 « retiré et zéroïsé ») ; que « vidé » signifie « effacé » n'est pas établi. Le rollback (C-11.3-12) et la révocation (C-11.1-34) sont-ils des « retraits du slot » ? Non dit.
4. « Slot précédent conservé pour rollback : à la signature du commit, ou après restauration » (C-16-09, l. 2635) face à C-11.1-49 (données de restauration « détruites » au moment de la signature) et à C-12.2-43 (ancien PSK en mémoire de transaction jusqu'à la signature) : « détruit » (§11.1) et « effacé » (§16) ne sont pas dits identiques ; le cas du rollback no-op (C-11.1-47) et de la génération non courante (C-11.2-23) n'est pas traité.
5. C-16-12 (l. 2638, « clés privées descellées du TPM ») : ni le processus ni les clés ne sont nommés ; C-15.4-03 (clés de la gateway scellées au TPM) et C-03.4-15 (la gateway scelle sa clé ML-DSA-87) ne parlent que de la gateway. Le tableau n'a aucune ligne pour Orion (DPAPI, stockage protégé : C-17.1-28, C-20.2-35, C-15.1-09) ni pour la clé privée X25519 d'invitation (C-15.2-31 : détruite à la consommation) ou le secret `Z` (C-15.2-60 : détruit par l'opérateur), dont l'effacement est prescrit hors de §16 sans la mention « conteneur à effacement » : « Chaque secret listé ci-dessous » (C-16-02) est une liste fermée.
6. Règle 2 (« Aucun secret n'apparaît … dans un buffer JSON ») et règle 3 (le tampon JSON est effacé après envoi lorsqu'il a contenu un engagement ou du matériel de mode) : un engagement ou du matériel de mode est-il un secret ? « Matériel de mode » n'est défini nulle part (C-07.1-22 le nomme : `kem_public_key`, `static_psk_commitment`) et la clé publique KEM et le ciphertext ne sont pas secrets (C-04.2-02, C-04.2-03).

**§17 Propriétés de sécurité (tensions entre le tableau 17.1 et le corps, voir aussi le §5)**

7. C-17.1-12 « énumération des pairs par les erreurs » : le mécanisme invoque « trois codes publics » ; les statuts HTTP du `release` (C-07.5-34 à -40 : 204, 400, 401, 403, 413, 415, 500) sont d'une autre nature et C-07.5-33 dit qu'ils « ne révèlent jamais l'état du slot » (README.md §4 point 7) ; « connexion liée au pair par mTLS » ne couvre ni le canal du `release` (source VIP) ni le classement tunnel (C-07.6-07 à -09). C-17.3-11 et C-21-57 précisent que les coûts de rejet ne sont pas constants.
8. C-17.1-13 « immobilisation par délai signé » : « strictement refusé hors borne » ne nomme pas la borne ; la borne `[1, 45]` est en C-07.2-14, alors que C-07.2-10 dit « strictement positif » pour le même champ (README.md §4 point 1).
9. C-17.1-11 « recherche exhaustive sur un PSK statique » : le mécanisme est « 32 octets issus d'un pipeline TRNG → DRBG ». Le corps dit que le code ne contrôle que la longueur (C-09.1-05, C-09.1-06), que la génération par le pipeline est une exigence de l'outillage (C-09.1-04), et §19 (C-19-20) admet un secret que le déploiement « possède déjà hors bande » : la propriété repose sur une condition que le code ne vérifie pas. Le sigle « TRNG » n'est employé dans aucune clause de §1 à §15 (C-04.3-01 : « source d'entropie plateforme fail-closed, puis DRBG »).
10. C-17.1-10 « corrélation de deux sessions `static_psk` » : seule la corrélation est revendiquée ; C-09.1-14 dit que la compromission du secret compromet toutes les sessions, passées et futures. C-09.1-11 recalcule l'engagement « pour chacun » des PSK statiques configurés (README.md §4 point 14).
11. C-17.1-01 à C-17.1-04 (premier handshake « ML-KEM-1024 avant WireGuard », substitution de `kem_public_key`, du ciphertext, confusion de pair « dans le HKDF ») : ces lignes ne sont pas conditionnées au mode `ml_kem`, alors que `static_psk` reste un mode v5 (C-19-20) qui n'utilise ni ML-KEM ni la dérivation HKDF (C-10-01, C-10-11) ; la `note` de C-17.1-01 dit « condition : aucune dans la ligne » ; C-20.1-01 ne relève le même écart que pour §20.1.
12. C-17.1-05 et C-17.1-06 « rejeu » : « à usage unique, consommé atomiquement » repose sur C-06.1-12 et C-06.1-13 ; C-07.1-18 laisse `client_nonce` non contrôlé et C-06.2-01 retire au cache sa fonction de sécurité ; la portée du « rejeu authentifié » (redémarrage, autre gateway) n'est pas définie (README.md §4 point 30). C-17.2-10 (« impossible et non simplement improbable ») est la formulation la plus forte du contrat.
13. C-17.1-20 « état incohérent après commit : point de non-retour unique, aucun rollback après signature » : la ligne vise l'état de la gateway ; C-17.3-04 et C-17.3-05 (non-revendication) et C-11.5-01 à C-11.5-19 admettent la divergence avec Orion ; « après son émission » reste ambigu (README-11-15.md §4 point 37).
14. C-17.1-21 « vieillissement d'un PSK : durée de vie de 24 h et renouvellement complet » : le mécanisme est déclaré « non validé » (C-20.0-09) et son interruption « pas encore mesurée » (C-21-29) ; la ligne ne porte pas cette condition.
15. C-17.1-22 « slot conservé pour un pair disparu : récupération à 300 s » : la ligne est sans condition ; C-17.3-03, C-21-08 et C-12.4-15 disent que la récupération suppose un keep-alive persistant, et C-17.3-02 que la détection n'est pas immédiate.
16. C-17.1-23 « tunnel mort après redémarrage gateway : renégociation Orion à 150 s » : sans condition ; C-12.5-27 exige un reçu de commit `ml_kem`, C-12.5-17 borne la renégociation à trois tentatives, et la borne « moins de trois minutes » (C-12.5-15, C-21-35) n'est pas dérivée des seuils (README-11-15.md §4 points 3 et 26).
17. C-17.1-26 « fuite après échec Orion : adaptateur conservé, paquets rejetés » : C-11.4-01 limite le cas à un échec « après la pose locale » ; avant la pose, ou à la déconnexion (C-07.5-31, C-12.2-19 : démontage de l'adaptateur), le mécanisme est autre ; la ligne ne distingue pas.
18. C-17.1-27 « downgrade réseau : planchers persistants des deux côtés » : C-14-12 (le redémarrage supprime l'état runtime plus fort), C-14-11 (baisse par édition de `network.toml` puis redémarrage) et C-11.5-24 (« conçu pour n'être desserré que par… ») nuancent « persistants » (README-11-15.md §4 point 11).
19. C-17.1-28 « vol du fichier d'identité Windows : DPAPI lié au compte » : aucune clause de §1 à §15 ne décrit DPAPI comme mécanisme v5 (C-15.1-08 le cite pour la v4 ; C-15.1-09 parle d'un « stockage protégé ») ; seul C-20.2-35 le prévoit à l'essai ; C-17.3-09 borne la portée (poste compromis sous le compte).
20. C-17.1-30 « demande d'enrôlement non autorisée ou rejouée : invitation… consommée atomiquement » : ENR-04 exige une consommation durable avant émission ; C-15.2-69 et -70 (marquer `consumed`, synchroniser le registre) la décrivent, sans le mot « atomique » (README-11-15.md §4 point 28).
21. Les 16 lignes en gras de §17.1 sont « celles que la v4 n'avait pas, ou n'avait qu'en partie » : le contrat ne dit pas lesquelles étaient absentes et lesquelles partielles (la v4 n'a pas été lue).
22. §17.2 (C-17.2-06) : l'horodatage écarte une requête « avant toute vérification cryptographique » ; C-13-34 place les « contrôles d'entrée FIPS 203/FIPS 204 » au contrôle 1 de l'Étape 4, avant la fraîcheur de l'horodatage (contrôle 2, C-13-35 : « avant toute cryptographie »). Les contrôles d'entrée FIPS sont-ils « cryptographiques » ? Non dit.
23. §17.2 (C-17.2-08) : « message interne qui nomme l'horloge » : l'horloge de la gateway ou celle du poste ? ; aucune clause du corps ne prescrit ce message ; la référence de l'horloge de la dérive de ±30 s n'est pas définie (README.md §4 point 32).
24. §17.3 (C-17.3-02) : « cinq minutes d'âge de handshake » ; le seuil est 300 s (C-04.5-25) et la période d'observation 10 s (C-12.4-05) : le délai de détection est de 300 s plus au plus une période d'observation ; « cinq minutes » est approximatif.
25. §17.3 (C-17.3-07, C-17.3-08) : « retirer un accès se fait par `helios peer remove` » ; le préambule (C-P-100, l. 160-162) cite `peer remove`, « API ou fichier » comme chemins d'arrivée du retrait.

**§18 et §19 Migration et fin des chemins hérités**

26. §18 étape 1 (« à côté de l'ancienne », C-18-06) et étape 7 (« retirer l'acceptation de l'ancienne CA », C-18-26) face à C-18-37 (« la gateway n'en épingle qu'une ») : entre le redémarrage de l'étape 5 et l'étape 7, la gateway accepte-t-elle deux CA ? C-03.4-19 et C-03.4-20 renvoient à `ROTATION-CERTIFICATS.md` (non lu).
27. Fenêtre d'indisponibilité : « le temps de l'import sur chaque poste, pas davantage » (C-18-28) face à « du redémarrage de la gateway à l'import du dernier profil » (C-21-43) ; aucune borne chiffrée ; « chaque poste » et « dernier profil » ne mesurent pas la même durée.
28. Outils et options de la migration : `init-key-negotiation --staging-dir`, `promote-key-negotiation` (C-18-30) et l'option `--rotate` du préambule (C-P-60) ne figurent pas dans §15.4 (C-15.4-01 à -05 décrivent `init-key-negotiation` sans option) ; l'ordre entre « vérifie à nouveau » et « remplace » dans `promote-key-negotiation` n'est pas écrit (C-18-33, C-18-34).
29. §19 C-19-01 : « calendrier de sécurité dépendant de l'horloge » n'est pas défini ; le corps contient des contrôles dépendant de l'horloge (dérive ±30 s, C-04.5-01 ; validité du certificat, C-03.4-31 et -32 ; fenêtre d'invitation, C-15.2-23 ; tolérance de 300 s du préambule, C-P-86). Lecture probable : « calendrier » = échéancier de migration ; non dit.
30. §19 C-19-05 : refus de la valeur filaire `0x00` ; le préambule (C-P-118, l. 189-191) lit `mode_id` `0` d'un manifeste de coffre comme `ml_kem` : même valeur, conteneurs différents (`mode_id` n'est défini dans aucune clause de §1 à §22).
31. §19 C-19-15 : « porte ou a porté, sous le même identifiant stable, une ancre » : où l'historique d'un profil est conservé, à quel moment le profil est classé et avec quel code d'erreur le refus est rendu ne sont pas dits (README.md §4 point 27 reste ouvert).
32. §19 C-19-23 : « les empreintes v2 » ; C-03.4-37 dit qu'« une seule représentation d'empreinte existe en v5 » et C-08-12 nomme le « certificat PQ v2 » : le sens d'« empreinte v2 » n'est pas défini. `helios peer list` doit montrer « les invitations consommées » alors que le registre des invitations est sur le poste opérateur (C-15.2-29) : comment la commande de la gateway les connaît n'est pas dit.
33. §19 C-19-19 (« toute nouvelle admission reçoit `ml_kem` comme plancher », comparer C-14-23 « sans exception ») face à C-19-20 et C-19-21 (le mode `static_psk` reste un mode v5 pour les déploiements qui possèdent le secret ; aucune admission automatique ne le choisit) : un pair `static_psk` admis avec le plancher `ml_kem` verrait ses requêtes refusées sous le plancher (C-14-01 : `static_psk` < `ml_kem` ; C-14-04) ; le plancher d'un pair `static_psk` n'est pas dit (il faudrait abaisser par édition de `network.toml`, C-14-11).

**§20 Plan de validation**

34. C-20-02 (« ne peut pas être déclarée implémentée sans les essais suivants ») et C-20.0-11 (« Tous restent obligatoires avant de déclarer la v5 implémentée ») : V1 est levé comme préalable (C-20.0-05) mais reste dans §20.2 (« Aucun ne peut être remplacé par une compilation WSL2 ») et le renouvellement reste « non validé » tant que V1 n'a pas un verdict PASS (C-20.0-09) : V1 compte-t-il dans « Tous » ? Le préambule dit « partiellement implémenté » (C-P-01).
35. C-20.1-01 : « dérivation identique des deux côtés, sur les deux modes » ; §10 ne s'applique qu'au mode `ml_kem` (C-10-01) et `static_psk` ne passe jamais par la dérivation (C-10-11).
36. C-20.1-39 : « chaque cause de refus produit exactement `rejected` sur le fil » ; C-05.3-03 réserve `protocol` aux trames, encodages et versions invalides, C-05.3-05 `internal`, C-13-51 dit « unique `rejected` » pour l'Étape 4 (README.md §4 points 3 à 5 ; README-11-15.md §4 point 17).
37. C-20.1-29 (au plus `2^20` appels) face au reseed « toutes les 4096 générations » du préambule (C-P-47) ; C-20.1-33 (« CTR-DRBG ni dérivé ni semé en pleine entropie ») : le texte ne dit pas si l'absence d'un seul des deux suffit au refus ; C-04.3-06, -07, -37 n'admettent que deux instanciations (avec fonction de dérivation, ou avec entropie pleine).
38. C-20.1-78 : « la relecture à chaud … échoue en nommant le pair » résout le point 22 de README-11-15.md §4 (résultat d'une relecture à chaud) ; « échouer » une relecture à chaud (rejet du fichier, arrêt du démon) n'est pas défini ; comparer C-09.1-03, C-12.1-29.
39. C-20.1-71 : « bornée à trois tentatives » face à C-12.3-40 (retentes à 1, 2, 4, 8 puis 15 minutes), C-11.4-06 et C-12.5-17 (README-11-15.md §4 points 1 et 2).
40. C-20.1-88 : « puis démontage et zéroïsation » : troisième formulation de l'ordre démontage / zéroïsation, après §12.2 (`release` avant le démontage, puis la zéroïsation) et §7.5 (zéroïse, puis démonte) ; l'ordre entre les deux n'est établi par aucun des trois textes (README-11-15.md §4 point 36).
41. C-20.1-94 : « preuve de possession WireGuard fausse ou secret X25519 nul refusés » : le refuseur n'est pas nommé (C-15.2-57 : Orion refuse le secret nul ; C-15.2-58 à -60 : l'opérateur recalcule et compare) ; README-11-15.md §4 point 29.
42. C-20.2-19 (§20.2, décision du 24 octobre 2026 : le rejeu sur un chemin dégradé est écarté) face au préambule (C-P-66, « chemin sain puis dégradé ») et à C-12.3-91 (le délai de confirmation « rend l'échec peu probable — pas … impossible sur un chemin dégradé, à forte perte ou à latence élevée ») : la recette du préambule et C-12.3-91 parlent du chemin dégradé que la décision du 24 octobre écarte.
43. C-20.2-21 et C-20.2-22 (un renouvellement qui n'aboutit pas laisse l'ancienne clé en place jusqu'à son échéance et reprogramme un essai) face à C-12.3-93 / C-20.0-07 (si V1 échoue : reconnexion complète pré-arbitrée) : deux politiques d'échec lisibles comme deux contextes (échec de la mesure V1 ; échec en production) mais le texte ne le dit pas ; C-12.3-40 à -42 portent le calendrier de reprise.
44. C-20.2-14 (observé « sur les deux backends ») : C-12.3-87 ne le dit pas pour le critère du handshake sous 5 secondes ; C-12.3-57 le dit pour les preuves de l'étape 8.
45. C-20.2-26 : « en moins de trois minutes, sans geste utilisateur » (C-12.5-15, état) devient un critère d'essai ; C-20.2-27 (« le journal des deux côtés doit nommer le vieillissement du handshake ») : C-12.5-16 ne prescrit que le journal client ; aucune clause ne prescrit le journal de la gateway pour ce cas.
46. C-20.2-34 : la taille de clé privée « passe de 4032 à 4896 octets » ; 4896 est la valeur de C-04.2-07 ; 4032 n'est citée dans aucune clause de §1 à §15 ; C-20.2-25 (règle de pare-feu du port de négociation sur `wg_iface`) et C-20.2-33 n'ont de clause de corps que partielle (C-15.4-03).

**§21 Limites connues (tensions avec les exigences du corps)**

47. C-21-01 → C-21-02 : « Chacune dit ce qui est hors périmètre, pourquoi, et ce qui la débloquerait » ; sur 13 limites, 6 seulement disent ce qui les lèverait (voir le tableau du §6).
48. C-21-34 (« aucun chiffre d'interruption ne doit être cité » tant que V1 n'est pas faite) ; or C-12.3-69 (« typiquement moins d'une seconde »), C-12.3-73 (« environ une toutes les 11 minutes ») et C-12.3-94 (« quelques secondes ») citent des chiffres ; C-12.3-88 et C-20.2-15 (« interruption sous une seconde ») sont des seuils d'acceptation, non des mesures.
49. C-21-12 et C-17.3-03 : « un client qui désactiverait le sien conserve la détection » face à « rien du tout si le pair n'a pas de keep-alive persistant » : le pronom « le sien » et le mot « pair » ne désignent pas clairement le même keep-alive (celui de la gateway, C-12.1-16, ou celui du client, C-12.1-17).
50. C-21-63 (« Le cycle complet des certificats est implémenté ») figure dans la section des limites connues et déclare un état livré ; il reprend l'énoncé du préambule (C-P-151) face au statut « partiellement implémenté » (C-P-01) ; « le §12.5 » (l. 3109) désigne `ROTATION-CERTIFICATS.md`, non le §12.5 de ce contrat (redémarrage de la gateway).
51. C-21-35 → C-21-38 : « moins de trois minutes » (README-11-15.md §4 point 3) ; C-21-28 (deux slots PSK simultanés non offerts par WireGuard) et C-12.2-44 (« jamais deux PSK valides ») : « valide » n'est pas défini (README-11-15.md §4 point 38).

**§22 Correspondance avec le code**

52. C-22-19 (l. 3140 : « `list` et `revoke` sans credential, car ils ne font que restreindre ») face au préambule (C-P-74, l. 123-125 : `invite`, `accept`, `sign-document`, `list`, `revoke` « sous un credential opérateur matériel »).
53. C-22-02 (« Cette table décrit la cible, pas l'état courant ») ; deux lignes (l. 3140, 3141) datent un retrait (« retiré au lot 7 de F14 »), qui est un état ; la même date de retrait est donnée au préambule (C-P-71, 15 novembre 2026) dans un amendement daté du 2026-10-27.

**Préambule (lignes 1-247)**

54. Reseed : « reseed toutes les 4096 générations » (C-P-47, l. 85-86) face à C-04.3-23 (intervalle d'au plus 2^20 appels `generate`) : valeurs différentes (4096 est inférieur à 2^20 ; 4096 est aussi la taille du cache anti-rejeu, C-04.5-08).
55. Limite connue déclarée (C-P-54, C-P-55) : la résistance à la prédiction par appel et le reseed avant chaque clé privée « restent une limite connue » alors que C-04.3-24 et C-04.3-35 les exigent (`must`) : le corps contient une exigence que l'implémentation déclare ne pas satisfaire (README.md §4 point 8).
56. Date de la note : 2026-08-09 (C-P-154, l. 231) face aux événements datés cités dans le même texte (alignement du 16 août, 2026-10-09, 2026-10-18, 2026-10-19, 2026-10-23, 2026-10-27, 15 novembre 2026, décision du 24 octobre 2026 en §20.2). L'en-tête n'est donc pas la date des déclarations d'état : ce lot écrit « non daté » en `note` quand ni la phrase ni son bloc ne portent de date, et cite la date et sa ligne quand le texte la porte.
57. Admission du pair : l'amendement du 2026-10-27 (C-P-70, l. 113-114) admet le pair par l'API d'administration dans le tunnel (`admin: false`, plancher ML-KEM) ; l'amendement du 2026-10-23 (C-P-88, l. 140-141) et C-15.2-07, C-15.2-75 passent par la ligne `heliosd peer add` imprimée ; `admin: false` n'existe que dans le préambule.
58. Transition de rotation entre l'invitation et le document : refusée par le préambule (C-P-96, l. 153-154 : « elle exige une nouvelle invitation ») ; C-15.3-19 applique « sans nouvelle confirmation » une transition signée par la CA épinglée de génération consécutive (README-11-15.md §4 point 31).
59. `mode_id` `0` lu comme `ml_kem` (C-P-118) : voir le point sur C-19-05 ci-dessus.
60. Statut : « partiellement implémenté » (C-P-01) face à « Le cycle complet des certificats est implémenté » (C-P-151), à « Le §15 est implémenté sur la branche … non fusionnée » (C-P-73) et à « Ce qui est en place et couvert par la régression » (C-P-125 à C-P-150).
61. « Les noms de structures et de fonctions cités sont ceux qu'attend le code Rust après bascule » (C-P-161) : le préambule cite des noms de code absents du corps (`aether::ml_dsa`, `aether::random`, `aws_lc_rs::rand::SystemRandom`, `NetworkConfig::adopt_runtime_secrets_from` repris en C-11.1-44) ; la phrase fait de ces noms une partie du contrat, sans que le code ait été lu.

**§0 Ce que la v5 change, et pourquoi**

62. C-00-12 : « Challenge, gateway et identités dans toutes les signatures et dans le HKDF » ; le `release` ne contient ni challenge ni horodatage (C-07.5-20), la confirmation et le commit ne signent que version, challenge et `transaction_id` (C-08.4-01, C-08.4-03 ; README.md §4 point 18).
63. C-00-26 : « tout le protocole passe en catégorie 5 » ; C-04.4-02 dit « sur toute la PKI de négociation » et C-04.4-05 garde ML-DSA-65 (catégorie 3) pour les artefacts éditeur (C-22-05).
64. C-00-09 : « Pipeline TRNG → seed/reseed → DRBG → PSK » ; C-04.3-01 : « source d'entropie plateforme fail-closed, puis DRBG … puis octets consommés » ; §17.1 : « TRNG → DRBG » : trois formulations du pipeline ; C-00-25 : « 24 h, plus événements » : « événements » n'est pas défini à cet endroit (le corps ajoute le plafond de 100 Gio, C-12.3-05).
65. C-00-14 : « Trois codes seulement » face aux statuts HTTP du `release` (README.md §4 point 7).
66. C-00-48 : « La gateway résout d'abord la VIP source …, compare la clé du message à ce pair, puis vérifie la signature PQ et l'identifiant propriétaire » ; C-07.5-44 liste aussi la comparaison de la clé gateway (C-07.5-17) et termine l'ordre par la signature ; l'identifiant propriétaire est contrôlé sous le sérialiseur (C-07.5-22, C-07.5-25) : l'ordre de la phrase de §0 et celui de §7.5 ne se superposent pas.
67. C-00-31 (micro-coupure « nommée et bornée ») : la seule borne est le critère « < 1 seconde » (C-12.3-88), non mesuré (C-21-29).
68. Le §5 de `README.md` (B03) classait comme « sans équivalent identifié » les énoncés du constat G, de la révocation qui domine (constat H) et du retrait ferme à 24 h (constat M) : C-00-51, C-00-53 et C-00-58 ont chacun un équivalent en §11.1, §11.2, §12.3 et §4.5 (ids en `note`) ; ce point annule cette partie du §5 de B03.

Total : 68 points.

## 5. Tableau §17.1 : mécanisme revendiqué, clauses du corps qui le portent, obligations

Colonne « Corps » : ids des clauses de §1 à §15 cités dans la `note` de la clause de la ligne (contrôle : chaque id existe) ; « Autres » : clauses de §16 à §22 ou du préambule citées. « Obligations proposées » : champ `obligations` de la clause (proposition) ; « Catalogue » : obligations dont la colonne « Contrat » du catalogue cite §17 ou §17.1 et qui touchent cette ligne. Les lignes en gras du contrat sont marquées (g).

| Clause | l. | Propriété | Mécanisme | Corps | Autres | Obligations proposées | Catalogue |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C-17.1-01 | 2657 | protection du premier handshake | ML-KEM-1024 avant WireGuard | C-09.2-01, C-01-01, C-02.1-01 | — | CLE-02 | CLE-02 (§16–17) |
| C-17.1-02 | 2658 | substitution de `kem_public_key` | signature ML-DSA-87 de la requête | C-08.2-01, C-04.4-01 | — | AUT-01, FIL-02 | — |
| C-17.1-03 | 2659 | substitution du ciphertext | signature ML-DSA-87 de la réponse | C-08.3-01, C-08-04, C-10.2-12 | — | AUT-01 | — |
| C-17.1-04 | 2660 | confusion de pair | clés WireGuard des deux bouts dans la requête, la réponse et le HKDF | C-08.2-01, C-08.3-01, C-10.2-01, C-10-09, C-10-10, C-02.1-04 | — | AUT-01, CLE-01 | — |
| C-17.1-05 | 2661 | rejeu d'une requête authentifiée (g) | challenge gateway à usage unique, consommé atomiquement | C-06.1-07, C-06.1-12, C-06.1-13, C-02.1-05, C-07.1-18, C-06.2-01 | — | FRA-02 | — |
| C-17.1-06 | 2662 | rejeu vers une autre gateway (g) | gateway visée signée et vérifiée avant toute pose | C-08.2-01, C-13-38, C-07.1-17 | — | FRA-02, AUT-01 | — |
| C-17.1-07 | 2663 | réponse d'une autre transaction | `transaction_id` et challenge vérifiés des deux côtés | C-07.2-03, C-07.2-04, C-08.3-01, C-13-37, C-13-43, C-08.4-01, C-08.4-03 | — | FRA-03 | — |
| C-17.1-08 | 2664 | changement de mode | mode signé et comparaison stricte | C-08.2-01, C-08.3-01, C-07.2-05, C-07.2-12 | — | AUT-01, FIL-03 | — |
| C-17.1-09 | 2665 | modification de l'horodatage | horodatage couvert par ML-DSA-87 | C-08.2-01, C-10.2-01, C-10.2-09 | — | FRA-04 | — |
| C-17.1-10 | 2666 | corrélation de deux sessions `static_psk` (g) | engagement HMAC lié à la transaction | C-09.1-09, C-09.1-12, C-09.1-07, C-09.1-14 | — | CLE-03 | CLE-03 (§17) |
| C-17.1-11 | 2667 | recherche exhaustive sur un PSK statique (g) | 32 octets issus d'un pipeline TRNG → DRBG | C-09.1-02, C-09.1-04, C-09.1-19, C-09.1-07 | C-19-20 | CLE-03, CLE-04 | CLE-03 (§17) |
| C-17.1-12 | 2668 | énumération des pairs par les erreurs (g) | connexion liée au pair par mTLS, trois codes publics, motifs au journal protégé | C-05.3-13, C-05.3-02, C-05.3-09, C-05.3-15, C-07.5-33, C-05.3-07, C-05.3-11 | C-17.3-11, C-17.3-13 | OBS-01, IDE-02 | OBS-01 (§5.3, §17.1, §17.3) |
| C-17.1-13 | 2669 | immobilisation par délai signé (g) | `confirmation_timeout_secs` strictement refusé hors borne | C-07.2-14, C-07.2-15, C-04.5-12, C-07.2-18, C-07.2-10, C-07.2-17 | — | FIL-03 | — |
| C-17.1-14 | 2670 | source UDP falsifiée | Retry QUIC avant TLS | C-13-13, C-13-23 | — | OBS-03 | OBS-03 (§4.5, §13, §17.1) |
| C-17.1-15 | 2671 | abus CPU par source réelle | limites par IPv4/préfixe IPv6, identité et plafond global | C-04.5-05, C-04.5-06, C-04.5-07, C-04.5-33, C-04.5-36 | — | OBS-03 | OBS-03 (§4.5, §13, §17.1) |
| C-17.1-16 | 2672 | rétention des permis QUIC | une phase par connexion et échéance absolue non renouvelable | C-04.5-13, C-04.5-34, C-04.5-35, C-06.1-17, C-04.5-03, C-04.5-04 | — | OBS-03, FRA-01 | OBS-03 (§4.5, §13, §17.1) |
| C-17.1-17 | 2673 | concurrence par pair | génération et sérialiseur commun à toutes les mutations | C-11.1-01, C-11.1-02, C-11.1-29, C-12.2-45 | — | ETAT-01 | — |
| C-17.1-18 | 2674 | PSK annoncé avant pose | installation gateway avant réponse | C-13-03, C-12.3-50, C-11.3-02 | — | ETAT-02 | — |
| C-17.1-19 | 2675 | confirmation sans clé WireGuard | progression du handshake vérifiée sur le backend gateway | C-11.2-12, C-13-87, C-13-89, C-13-93 | — | AUT-03, ETAT-03 | — |
| C-17.1-20 | 2676 | état incohérent après commit (g) | point de non-retour unique, aucun rollback après signature | C-11-02, C-11-03, C-11.2-07, C-11.1-49 | C-17.3-04, C-17.3-05 | ETAT-06 | — |
| C-17.1-21 | 2677 | vieillissement d'un PSK (g) | durée de vie de 24 h et renouvellement complet | C-04.5-16, C-04.5-18, C-04.5-19, C-12.3-04, C-12.3-37 | C-20.0-09, C-21-29 | VIE-03 | — |
| C-17.1-22 | 2678 | slot conservé pour un pair disparu (g) | récupération à 300 s d'âge de handshake | C-04.5-25, C-12.4-04, C-12.4-07, C-12.4-14 | C-17.3-02, C-21-03, C-21-07 | VIE-06 | — |
| C-17.1-23 | 2679 | tunnel mort après redémarrage gateway (g) | renégociation Orion à 150 s d'âge de handshake | C-04.5-24, C-12.3-33, C-12.5-27, C-12.5-04, C-12.5-08, C-12.5-15 | C-21-35 | VIE-07, ETAT-08 | — |
| C-17.1-24 | 2680 | retrait demandé par un autre pair (g) | VIP source résolue vers la clé WireGuard admise, puis certificat et signature ML-DSA-87 du même pair | C-07.5-15, C-07.5-44, C-07.5-19 | — | VIE-04 | — |
| C-17.1-25 | 2681 | ancien retrait rejoué contre un nouveau tunnel (g) | `installed_transaction_id` propriétaire et génération courante obligatoires | C-07.5-22, C-07.5-21, C-07.5-23, C-11.1-36, C-07.5-12, C-07.5-25 | — | VIE-04, ETAT-01 | — |
| C-17.1-26 | 2682 | fuite après échec Orion | adaptateur conservé, paquets rejetés | C-11.4-03, C-11.4-04, C-07.5-31, C-12.2-19 | — | VIE-09 | — |
| C-17.1-27 | 2683 | downgrade réseau | planchers persistants des deux côtés | C-14-02, C-14-04, C-14-07, C-02.1-06, C-14-12, C-14-11 | — | ETAT-09, ETAT-04 | — |
| C-17.1-28 | 2684 | vol du fichier d'identité Windows | DPAPI lié au compte | C-15.1-08, C-15.1-09 | C-20.2-35, C-17.3-09 | OBS-05 | OBS-05 (§16–17, §20) |
| C-17.1-29 | 2685 | fuite de clé privée à l'enrôlement (g) | aucune clé privée dans le document | C-15.1-09, C-15.1-10, C-15.1-08 | — | ENR-07 | — |
| C-17.1-30 | 2686 | demande d'enrôlement non autorisée ou rejouée (g) | invitation opérateur ciblée, expirante et consommée atomiquement | C-15.2-12, C-15.2-26, C-15.2-29, C-15.2-34, C-15.2-64, C-15.2-74 | — | ENR-02, ENR-04 | — |
| C-17.1-31 | 2687 | absence de possession WireGuard (g) | challenge X25519 opérateur dédié et HMAC lié aux trois clés | C-15.2-52, C-15.2-54, C-15.2-55 | — | ENR-03 | — |
| C-17.1-32 | 2688 | substitution du document d'enrôlement (g) | CA épinglée avant la demande, signature JCS et hash de la demande | C-15.3-08, C-15.3-09, C-15.3-13, C-15.3-14, C-15.3-16 | — | ENR-06, ENR-01 | — |

Lignes de §17.2 : obligation FRA-04 (colonne « Contrat » : §4.5, §6, §17.2) rattachée à C-17.2-01 à C-17.2-10 ; lignes de §17.3 : OBS-01 (« §17.3 ») rattachée aux non-revendications C-17.3-11 à C-17.3-13 ; les autres non-revendications ne sont citées par aucune colonne « Contrat » (rattachements proposés : VIE-06, ETAT-06, VIE-07, VIE-03, VIE-09, ENR-05, ETAT-07, OBS-05, OBS-03).

Lecture : voir le §4 (points relatifs à §17) pour les lignes dont le mécanisme est décrit autrement ou sous condition ailleurs (lignes 2661, 2662, 2666, 2667, 2668, 2669, 2676, 2677, 2678, 2679, 2682, 2683, 2684, 2686) ; aucune ligne n'a une colonne « Corps » vide.

Obligations du catalogue dont la colonne « Contrat » touche §16 à §22 (13) : ENR-05, IDE-04, FIL-01, FRA-04, CLE-02, CLE-03, CLE-05, ETAT-09, VIE-09, OBS-01, OBS-03, OBS-04, OBS-05 ; contrôle exécuté : chacune est rattachée à au moins une clause de ce lot (ENR-05 9, IDE-04 14, FIL-01 20, FRA-04 14, CLE-02 3, CLE-03 10, CLE-05 24, ETAT-09 65, VIE-09 11, OBS-01 20, OBS-03 23, OBS-04 15, OBS-05 13).

## 6. Limites connues de §21 : ce qui est restreint, le pourquoi, la levée dite par le texte

| Limite (clause) | Restreint | Pourquoi (clause) | Levée dite par le texte (clause) |
| --- | --- | --- | --- |
| C-21-03 | la détection d'un client disparu (cinq minutes, contre trente-cinq secondes en v4) | le signal vient du plan de données (C-21-04) ; plus rapide serait traiter une coupure ordinaire comme une disparition (C-21-05) | un canal de contrôle permanent, « exactement ce que la v5 supprime » (C-21-06) |
| C-21-07 | la vivacité (dépend du keep-alive) | sans keep-alive persistant, aucune détection (C-21-08) | aucune ; la dépendance est traitée par la pose du keep-alive par la gateway (C-21-09 à -11) ; reste hors de portée un client qui désactiverait « le sien » (C-21-12, C-21-13) |
| C-21-14 | l'effacement anticipé du PSK à la déconnexion (`release` best-effort) | il suppose un arrêt propre d'Orion et un tunnel capable de joindre l'API (C-21-15) ; la réponse HTTP peut disparaître (C-21-19) | aucune |
| C-21-21 | l'accord des deux bouts sur le verdict d'une transaction | le problème des deux généraux (C-21-23) | aucune ; la v5 choisit quel côté porte l'ambiguïté (C-21-24) |
| C-21-25 | la continuité du trafic au renouvellement d'un PSK | la preuve exigée impose de forcer un handshake (C-21-26) ; l'interruption vaut un handshake (C-21-27) | deux slots PSK simultanés par pair, que WireGuard n'offre pas (C-21-28) |
| C-21-29 | toute valeur chiffrée de l'interruption | le raisonnement de §12.3 n'a pas été confronté à un plan de données réel (C-21-31) | la mesure V1 sur cible (C-21-32) ; son échec choisirait la reconnexion complète (C-21-33) |
| C-21-35 | la continuité des tunnels négociés au redémarrage de `heliosd` | les PSK négociés ne sont pas persistés, « ce choix est volontaire » (C-21-36, C-21-37) | aucune ; les clients se réparent seuls en moins de trois minutes (C-21-38) |
| C-21-41 | la continuité du parc Helios pendant la migration v4 → v5 | aucune double pile Helios (C-21-42) | la fenêtre se réduit en préparant tous les documents avant, « pas autrement » (C-21-44) |
| C-21-46 | l'automatisation de la confiance initiale | la valeur du premier contrôle dépend d'un opérateur qui la lit réellement (C-21-49) | une ancre déjà distribuée par l'installation d'Orion ou une attestation d'entreprise (C-21-50) |
| C-21-51 | la simplicité de l'enrôlement (invitation avant demande, registre) | la clé X25519 éphémère doit rester disponible jusqu'à la consommation (C-21-53) | aucune ; perdre le registre invalide les invitations en attente (C-21-55, C-21-56) |
| C-21-57 | l'indistinguabilité temporelle des refus | une différence de coût entre validation syntaxique et ML-DSA reste observable (C-21-61) | la supprimer demanderait d'exécuter les opérations coûteuses sur toute entrée hostile, ce qui contredirait la défense DoS (C-21-62) |
| C-21-63 | (déclaration d'état, pas une limite) le cycle complet des certificats | — | ce qui reste : deux décisions opérateur et la validation sur cible (C-21-65) |
| C-21-67 | toute preuve de WSL2 sur les effets matériels | — | les essais de §20.2 sur machines cibles (C-21-68) |

Sur les 13 paragraphes, 6 nomment explicitement ce qui lèverait la limite (détection, renouvellement, mesure, confiance initiale, temps constant, fenêtre de migration en partie) ; les autres disent « aucune » ou renvoient à autre chose : la phrase d'ouverture de §21 (C-21-02) est plus générale que le contenu.

## 7. Résolution des renvois vers §16 à §22 laissés ouverts par les parties précédentes

Renvois de `README.md` §6 (première moitié) et de `README-11-15.md` §6, avec la clause cible de ce lot. Aucun renvoi vers §16 à §22 n'est laissé ouvert ; restent non lus les documents hors contrat (`ROTATION-CERTIFICATS.md`, `TESTING.md`, ADR, `OPERATOR-TOOLING.md`, `AGENTS.md`).

| Ligne et clause source | Renvoi | Clauses cibles (B04b) |
| --- | --- | --- |
| l. 540, C-03.4-38 (ancienne empreinte `serde_json`) | §19 | C-19-04 (empreinte PQ `serde_json` refusée au chargement de `network.toml`), C-19-05 (`classic`, `0x00`, valeur réservée refusés), C-19-12 (certificat PQ v1 / ML-DSA-65 refusé avant admission), C-19-15 (« connu comme Helios »), C-19-22 et C-19-23 (audit avant bascule) |
| l. 718, C-04.4-03 (certificats PQ à réémettre, parc ré-enrôlé) | §18 | C-18-01 (incompatibilité sur tous les axes), C-18-05 (procédure « dans cet ordre »), C-18-06 à C-18-26 (étapes 1 à 7), C-18-27 à C-18-29 (fenêtre d'indisponibilité), C-18-22 (clients v4 coupés à l'étape 5), C-18-30 à C-18-36 (outillage), C-18-37 (CA opérateur) ; C-21-41 à C-21-45 (limite) |
| l. 1193, C-07.6-20 (comportement du noyau et de WireGuard-NT face à la réinitialisation du pair ; règle de pare-feu réelle sur `wg_iface`, « ne sont pas mesurés ») | §20.2 | C-20.2-24 (comportement de `remove_peer` puis `configure_peer` sur le noyau et sur WireGuard-NT), C-20.2-25 (règle de pare-feu réelle du port de négociation sur `wg_iface`), C-20.2-07 (renouvellement à chaud, V1) à C-20.2-18 (la réinitialisation de la session est le geste mesuré ; critères C-20.2-13 à C-20.2-17), C-20.2-04 et C-20.2-06 (pose réelle sur le noyau et sur WireGuard-NT) |
| l. 1434, C-09.2-09 (clé ML-KEM zéroïsée après décapsulation) | §16 | C-16-04 (ligne « clé privée ML-KEM éphémère » : « immédiatement après décapsulation, avant la dérivation ») |
| l. 2006, C-12.3-85 (mesure V1, TESTING) | §20.2 | C-20.2-07 à C-20.2-18 (V1 : définition, levée, critères, repli) |
| l. 2009, C-12.3-86 (mesure ne bloque plus l'écriture du code) | §20.0 | C-20.0-05 (levée par décision), C-20.0-06 (mesure sur le code de production), C-20.0-07 (repli), C-20.0-09 (renouvellement « non validé ») |
| l. 2384, C-14-25 (admission sans certificat PQ refusée) | §19 | C-19-18 (« Une admission sans certificat PQ est refusée »), C-19-19, C-19-20 et C-19-21 |
| renvoi indirect : rôle de l'horodatage (§17.2), cité l. 259 (ligne 4 du tableau de §0) | §17.2 | C-17.2-01 à C-17.2-10 ; C-00-06 (ligne 4 du tableau de §0) |
| renvoi indirect : « hygiène mémoire » (README.md §6, C-09.2-09, C-10.2-13) | §16 | C-16-01 à C-16-17 |
| renvoi indirect : « fin des chemins hérités », C-03.4-38, C-14-25 | §19 | C-19-01 à C-19-23 |
| renvoi indirect : propriétés de confidentialité (CLE-02, CLE-05) qui s'appuient sur §16 et §17 | §16, §17 | C-16-01 à C-16-17 (effacement) ; C-17.1-01 (premier handshake), C-17.1-10 et C-17.1-11 (`static_psk`), C-17.3-01 à C-17.3-13 (non-revendications) |
| renvoi indirect : « enrôlement », « ctx de §8 » (README.md §6) et migration | §18, §19 | C-18-05, C-19-04 à C-19-14 ; C-P-30 à C-P-68 (limites d'implémentation et migration du `ctx`) |
| renvois du préambule et de §0 vers §16 à §22 : l. 105 (§20.0), l. 179 (§19), l. 225 (§21), l. 259 (§17.2), l. 267 et 268 (§19), l. 271 (§16), l. 275 (§20), l. 292 (§21) | §16 à §21 | C-20.0-01 à C-20.0-11 (§20.0) ; C-19-05 (§19, l. 179 et 267) ; C-19-04 (§19, l. 268) ; C-21-01 à C-21-69 (§21, l. 225 et 292) ; C-17.2-01 à C-17.2-10 (§17.2, l. 259) ; C-16-01 à C-16-17 (§16, l. 271) ; C-20-01 et C-20-02, C-20.1-01 à C-20.2-44 (§20, l. 275) |

Renvois hors contrat toujours non résolus (documents non lus) : `ROTATION-CERTIFICATS.md` (l. 226, 238, 2955, 3109, 3131, en plus de celles de `README-11-15.md` §6), `docs/testing/TESTING.md` (l. 2971, 2992), ADR-005, ADR-008, `OPERATOR-TOOLING.md` (l. 116), `renouvellement-psk-design` (l. 201), `AGENTS.md` (l. 3144) ; symboles de code non vérifiés.

### Énoncés repérés par `README.md` §5 (B03) hors périmètre, maintenant inventoriés

| Lignes | Clauses de `clauses-00.yaml` |
| --- | --- |
| 71-98 (aléa, ML-DSA, `ctx`) | C-P-30 à C-P-57 |
| 99-101 (migration du `ctx`) | C-P-58 à C-P-60 |
| 102-109 (renouvellement, V1) | C-P-61 à C-P-68 |
| 111-157 (amendements d'enrôlement) | C-P-69 à C-P-98 |
| 159-175 (état `revoked`) | C-P-99 à C-P-107 |
| 177-194 (retrait de `classic`) | C-P-108 à C-P-120 |
| 196-201 (renouvellement dans le tunnel) | C-P-121 à C-P-124 |
| 203-227 (« en place ») | C-P-125 à C-P-152 |
| 245 (noms de code) | C-P-161 |
| 254-275, 287-294, 327-336 (tables de §0) | C-00-02 à C-00-59 |
| 296-319 (vivacité, `release`) | C-00-40 à C-00-50 |

Les trois énoncés que B03 jugeait « sans équivalent identifié » ont un équivalent : « la révocation domine » (C-00-53 ↔ C-11.1-07, C-11.1-34), « retrait ferme à 24 h, la fenêtre de renouvellement est incluse » (C-00-58 ↔ C-12.3-08, C-12.3-09, C-04.5-19), « le commit exige aussi une progression du handshake » (C-00-51 ↔ C-11.2-04, C-11.2-15, C-13-89). L'énoncé « une déconnexion brutale … retombe sans reprise sur la récupération à 300 secondes » (l. 318-319) a pour équivalents C-04.5-41 et C-12.4-07 ; il est repris par C-21-14.

## 8. Énoncés qui n'existent que dans le préambule ou dans §0

Résultat principal de la partie B. Une entrée est « seule » quand sa `note` dit « n'existe que dans le préambule » (ou « §0 ») ; une entrée est « partielle » quand elle a un équivalent qui ne couvre qu'une partie de l'énoncé (`note` : « équivalent partiel »). Recherche exécutée dans les quatre fichiers d'index (résumés et notes) puis, pour chaque candidat, grep dans le contrat entier (lignes 338 à 3145) des jetons caractéristiques : `HELIOS_ENROLLMENT_REGISTRY`, `2^53`, `enrollment-<`, `mode_id`, `admin: false`, `heliosd run`, `client_pq_certificate`, `RAND_bytes`, `aws_lc_rs`, « tolérance », « balayage », « octet non imprimable », « instantané » (une occurrence hors préambule : l. 2068, sans lien avec la reprise d'instantané du DRBG).

Après la revue B04b, toutes les phrases des lignes 3 à 227 qui rapportent une correction, une livraison ou un choix d'implémentation sont `rationale-only` / `is` ; la marque entre crochets distingue celles que l'index avait d'abord classées comme règles (`requirement`, `prohibition`, `error`, `ordering`, `state`) de celles qui étaient déjà des déclarations d'état.

**Énoncés seuls (26).**

- C-P-01 (l. 3-3) : Statut : partiellement implémenté. [déclaration d'état ou énoncé non prescriptif]
- C-P-02 (l. 3-4) : Le protocole servi par le code est la v5. [déclaration d'état ou énoncé non prescriptif]
- C-P-05 (l. 7-9) : Six des sept défauts bloquants relevés par la revue du 6 août 2026 ont été corrigés. [déclaration d'état ou énoncé non prescriptif]
- C-P-06 (l. 11-13) : Les deux défauts bloquants restants dans le cycle transactionnel du PSK sont corrigés. [déclaration d'état ou énoncé non prescriptif]
- C-P-12 (l. 32-34) : La garde de destruction ne se désarme qu'après le retour du rollback. [règle de l'index avant revue, maintenant déclaration d'état : était ordering/must]
- C-P-14 (l. 40-41) : Une revue supplémentaire du 7 août a fermé les deux dernières courses de cette correction. [déclaration d'état ou énoncé non prescriptif]
- C-P-31 (l. 73-74) : Le reste de l'alignement cryptographique du 16 août est livré. [déclaration d'état ou énoncé non prescriptif]
- C-P-46 (l. 83-85) : La source a un état par thread. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-51 (l. 90-91) : L'adaptation native appelle `RAND_bytes_with_user_prediction_resistance` via `aws-lc-sys` avec 32 octets du DRBG public séparé. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-52 (l. 91-92) : Le matériau de 32 octets est injecté comme donnée additionnelle. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-57 (l. 95-97) : La levée de la limite exige une API du fournisseur qui garantisse la résistance à la prédiction aussi pour ses clés internes ML-KEM/TLS, san… [déclaration d'état ou énoncé non prescriptif]
- C-P-72 (l. 118-119) : Le parcours Orion est à valider en recette sous Windows. [déclaration d'état ou énoncé non prescriptif]
- C-P-73 (l. 121-123) : Le §15 est implémenté sur la branche `feat/v5-enrolement`, non fusionnée. [déclaration d'état ou énoncé non prescriptif]
- C-P-80 (l. 130-130) : Orion refuse un document v1 Helios en nommant la procédure qui le remplace. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-86 (l. 138-139) : Une tolérance d'horloge de 300 s s'applique au bord d'ouverture de la fenêtre. [règle de l'index avant revue, maintenant déclaration d'état : était parameter/is]
- C-P-87 (l. 138-139) : La tolérance d'horloge de 300 s ne s'applique jamais à l'échéance de la fenêtre. [règle de l'index avant revue, maintenant déclaration d'état : était prohibition/must-not]
- C-P-91 (l. 145-146) : L'identité scellée s'appelle `enrollment-<request_id>`. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-102 (l. 164-166) : Chaque section qui agit sur un slot (préparation, pose du candidat, confirmation, commit, rollback, `release`, récupération) confronte d'abo… [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-107 (l. 174-175) : Un pair laissé bloqué par un rollback en échec redevient récupérable par un simple `peer remove` suivi d'une réadmission. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-115 (l. 185-187) : `heliosd run` réécrit un `network.toml` antérieur portant `"classic"` avant son premier chargement. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-117 (l. 188-189) : La réécriture conserve les valeurs du fichier, pas ses commentaires ni l'ordre de ses clés. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-123 (l. 196-201) : La conception du renouvellement est dans le document `renouvellement-psk-design`. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-154 (l. 231-231) : Date de la note : 2026-08-09. [déclaration d'état ou énoncé non prescriptif]
- C-P-158 (l. 241-243) : Le code sert déjà une partie de cette cible en v5. [déclaration d'état ou énoncé non prescriptif]
- C-P-161 (l. 245-246) : Les noms de structures et de fonctions cités sont ceux qu'attend le code Rust après bascule. [déclaration d'état ou énoncé non prescriptif]
- C-00-28 (l. 277-279) : Trois de ces changements renversent une décision de l'ADR-005 : la fermeture de QUIC (§5 de l'ADR), le niveau de signature (§2) et l'abandon… [§0]

**Énoncés partiellement équivalents (26)** : le complément qui n'existe que dans le préambule est dit en `note`.

- C-P-03 (l. 4-4) : La v4 n'est plus servie. [déclaration d'état ou énoncé non prescriptif]
- C-P-10 (l. 31-32) : Chaque phase est bornée par ce qui reste de l'échéance. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-13 (l. 35-38) : Le repos du §11.3 se lit sur le slot, pas sur la présence d'un enregistrement de transaction. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-15 (l. 45-47) : La vérification d'appartenance, l'écriture backend et l'insertion de la transaction forment une seule section sérialisée. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-28 (l. 67-67) : Le budget par identité n'est débité que d'un pair admis. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-34 (l. 75-76) : `aether::ml_dsa` refuse un contexte vide, celui d'un autre type, un NUL ou un octet non imprimable. [règle de l'index avant revue, maintenant déclaration d'état : était error/must]
- C-P-48 (l. 83-88) : La source fait une réinstanciation avant toute sortie après fork ou reprise d'instantané. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-56 (l. 93-95) : La bannière de démarrage ne revendique pas cette garantie. [déclaration d'état ou énoncé non prescriptif]
- C-P-84 (l. 136-137) : Le registre des invitations est `~/.helios/enrollment-invitations`, que `HELIOS_ENROLLMENT_REGISTRY` déplace. [règle de l'index avant revue, maintenant déclaration d'état : était parameter/is]
- C-P-90 (l. 143-144) : Le document refuse les flottants et les entiers au-delà de 2^53, que JCS ne signe pas sans ambiguïté. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-92 (l. 145-146) : Le document ne nomme aucune identité, et le profil n'en porte pas. [règle de l'index avant revue, maintenant déclaration d'état : était prohibition/must-not]
- C-P-93 (l. 147-149) : Un document qu'aucune demande en attente n'attend s'affiche en brouillon sans clé privée, non vérifié. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-94 (l. 147-149) : Ce document n'est jamais complété par une clé locale. [règle de l'index avant revue, maintenant déclaration d'état : était prohibition/must-not]
- C-P-95 (l. 150-152) : Le point 4 du §15.3 est appliqué strictement : la clé WireGuard gateway, le `server_name`, la leaf gateway et la `CA-PQ` du bloc de confianc… [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-100 (l. 160-162) : Le retrait d'un pair (`peer remove`, API ou fichier) arrive à la gateway comme un nouveau `network.toml`. [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-P-101 (l. 162-163) : L'orchestrateur retire le pair du plan de données et refuse dès lors toute pose de PSK pour lui. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-103 (l. 166-168) : Le balayage de récupération, toutes les 10 s, confronte de même à l'admission courante les slots que rien ne touche. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-104 (l. 168-170) : Un pair qui n'est plus admis passe en `revoked` : génération incrémentée, transactions et réservation abandonnées, candidat et données de ro… [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-106 (l. 168-174) : L'état `revoked` est terminal jusqu'à une nouvelle admission de la clé, qui repart d'un slot vide sous une nouvelle génération. [règle de l'index avant revue, maintenant déclaration d'état : était state/is]
- C-P-111 (l. 181-183) : Un pair WireGuard ordinaire n'a aucun plancher (`minimum_key_negotiation_mode` absent de `network.toml`) et ne négocie pas. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-112 (l. 183-184) : Un pair qui négocie doit avoir un plancher. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-113 (l. 183-184) : Un plancher suppose une identité PQ ; le chargement refuse les deux incohérences. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-114 (l. 184-186) : Un `network.toml` antérieur qui porte encore `"classic"` est refusé au chargement. [règle de l'index avant revue, maintenant déclaration d'état : était error/must]
- C-P-116 (l. 186-187) : Dans la réécriture, un pair sans identité PQ perd la clé et un pair avec identité PQ reçoit `ml_kem`. [règle de l'index avant revue, maintenant déclaration d'état : était requirement/must]
- C-P-120 (l. 192-194) : Le discriminant de type de profil, livré auparavant, est porté par le document `.orion`, scellé par le manifeste v5 et lu par le chemin de c… [règle de l'index avant revue, maintenant déclaration d'état : était definition/is]
- C-00-48 (l. 315-317) : La gateway résout d'abord la VIP source vers son unique pair admis, compare la clé du message à ce pair, puis vérifie la signature PQ et l'i… [§0]

Les 20 lignes du tableau de §0, les constats A à N et le canal de libération ont tous un équivalent dans §1 à §22 (ids en `note`) ; le seul énoncé de §0 sans équivalent est le renversement de l'ADR-005 (C-00-28, document hors contrat). Les énoncés suivants du préambule changent ce que dit le contrat si on les prend au sérieux : la limite connue sur la prédiction par appel et le reseed avant chaque clé privée (C-P-54, C-P-55 contre C-04.3-24, C-04.3-35), la valeur de reseed 4096 (C-P-47 contre C-04.3-23), la tolérance d'horloge de 300 s, l'admission par l'API d'administration (`admin: false`), la lecture de `mode_id` `0` comme `ml_kem`, la réécriture de `network.toml` par `heliosd run`, le refus des entiers au-delà de 2^53 et la règle « transition de rotation refusée entre l'invitation et le document » (C-P-96).

## 9. Modification de `check_index.py`

Seule la prise en charge de la section `P` (préambule, lignes 1-247) et de la section `0` (§0) est ajoutée ; aucun contrôle n'est affaibli. Changements exacts (`git diff --numstat` : 15 lignes ajoutées, 7 supprimées, remplacées par des lignes ajoutées ; 127 lignes au total contre 117) :

1. `ID_RE` accepte `P` : `^C-(\d{2}|P)(\.\d+)?-(\d{2,})$` ; la section `0` s'écrit `00` dans l'id (`C-00-nn`), comme les autres sections à un chiffre.
2. Nouvelle constante `ORDER = ["P", "0", "1", ..., "99"]` et fonction `idpre(sec)` (préfixe d'id attendu pour une section : `P` tel quel, sinon `zfill(2)` + sous-section). Le contrôle « id et section concordent » appelle `idpre` au lieu de l'expression numérique ; résultat inchangé pour les sections numériques.
3. L'attribution d'une section à chaque ligne du contrat part de `P` (les lignes avant le premier titre numéroté) et le titre `## 0.` ouvre la section `0` : `sec_of, cur, head_line = {}, "P", {"P": 1}`.
4. `tops` contient des chaînes de premier niveau (`"P"`, `"0"`, `"11"`…) ; le calcul de la zone de couverture utilise `ORDER` : début à la ligne du plus petit premier niveau, fin à la ligne du titre du premier niveau suivant (ou fin du fichier). Pour `0` et `P`, la zone est les lignes 1 à 337.
5. Le tri de la ligne « by section » utilise `ORDER`.

Vérifications exécutées : (a) `clauses-01-10.yaml` seul, `clauses-11-15.yaml` seul, et les deux ensemble : sortie identique octet pour octet à celle de la version de départ (`974922c5`) ; (b) les deux nouveaux fichiers et le répertoire entier : 0 erreur ; (c) tests négatifs sur des copies altérées de `clauses-00.yaml`, un par contrôle touché : id `C-P-01` avec `section: '0'` → 3 erreurs (id/section, section déclarée ≠ section de la ligne) ; clause `P` dont `lines` est en §0 → erreur de section et d'ordre ; `security-claim` en `must` → erreur ; citation absente des lignes → erreur ; id `C-Q-01` → « malformed id ». Le script ne détecte toujours ni un résumé qui change une borne, une modalité ou un quantificateur, ni un intervalle trop large, ni l'omission d'une exigence (limites déjà relevées par les revues B03 et B04a).

## 10. Auto-contrôle (réellement exécuté)

Scripts jetables (hors dépôt) : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/aud-01-b04b/` : `gen.py` et `a1.py` à `a4.py`, `b1.py` à `b4.py` (saisie des clauses et génération du YAML, avec vérification des citations et des ancres), `lint.py` (jetons du résumé absents des lignes : backticks, nombres, mots de rang), `lint2.py` (mots de cinq lettres du résumé absents des lignes), `chk171.py` (ligne de §17.1 contre résumé), `xref.py` (ids cités en notes), `show.py` (clause contre lignes du contrat), `gen_readme.py`.

- Tirage : `random.seed(5021); random.sample(ids, 60)` sur les 480 clauses de ce lot hors §17 et §21 (états successifs du fichier ; dernier tirage sur l'état final ; les 8 entrées nouvelles du dernier tirage ont été relues à leur tour). Plus **toutes les entrées de §17** (33 de §17.1, 10 de §17.2, 13 de §17.3 = 56) et **toutes celles de §21** (69) : 185 clauses distinctes relues une par une en rouvrant le contrat aux lignes citées et en comparant résumé, citation, intervalle, modalité et note.
- §17.1 : les 32 lignes comparées par programme (propriété et mécanisme du résumé identiques à la ligne du contrat, repérage du gras) : 0 écart.
- Défauts trouvés avant correction (comptes reconstitués à partir des corrections appliquées, non d'un différentiel de fichiers) :
  - intervalle `lines` qui ne contenait pas le sujet, la condition ou la borne du résumé (sujet de la puce, « le sien », « Il », nom de la commande, « V1 », « en place et couvert par la régression », élément de liste au-delà de la dernière ligne) : environ 130 entrées, dont 51 de §20.1 et §20.2 corrigées par la règle « début de puce » (§1 point 3), 27 autres en partie A (dont C-17.2-04, -08, C-17.3-03, C-21-05, -13, -16 à -20, -33, -34, -44, -48, -50, -52, -53, -56) et environ 50 en partie B (dont 26 puces « en place ») ;
  - résumé avec glose, sujet reformulé ou condition ajoutée : 12 (C-21-16 « du `release` », C-21-59 « de refus », C-21-65 « de ce document-là », le résumé de la bannière de démarrage de `aether::random` « (§4.3) », trois résumés de la source DRBG « Le DRBG de la source », la tolérance de 300 s « de l'invitation », C-19-16 « d'un profil », cinq résumés de §20.1 « le DRBG ») ;
  - modalité ou scission : 3 (C-21-69 incohérente avec C-21-66 ; « `aether::random` ne contient aucun état DRBG » (C-P-40/-41) et « transition de rotation … n'est pas acceptée : elle exige une nouvelle invitation » (C-P-96/-97) mêlaient une négation prescriptive et une partie positive) ;
  - note fausse : 2 (la note de C-20.2-19 prêtait à C-12.3-91 « impossible » alors que le texte dit « pas ce qui le rend impossible » ; l'équivalent d'unicité des empreintes de C-20.1-43 était cité en §3.4 au lieu de C-03.3-06 et -07) ; 1 id inexistant en note (C-19-24) et 27 occurrences de jokers « C-xx-* » remplacées par des plages ;
  - transcription fausse des retours à la ligne du contrat (citation introuvable dans l'intervalle, détectée par le script à la première génération) : 7 ;
  - omissions : aucune exigence normative omise ; trois énoncés non normatifs ajoutés après la relecture de la couverture : le renvoi à §21 des lignes 225-227 (C-P-152), la phrase sur l'ADR-005 (l. 234-236) et la phrase sur le seul canal supprimé (l. 297-299) ;
  - valeur numérique fausse, modalité inversée, ancre fausse : 0.
- Taux sur les échantillons, avant correction : §17 : 3 entrées défectueuses sur 56 (5 %), toutes de type intervalle ; §21 : 18 sur 69 (26 %) ; tirage aléatoire de 60 : 4 sur 60 (7 %) (« la bannière ne revendique pas cette garantie » et « Sa validation sur cible n'est pas faite » : intervalle ; « ne contient aucun état DRBG » et « transition de rotation » : scission). Après correction, relecture des 8 entrées nouvelles du dernier tirage : 0 défaut ; les autres entrées n'ont subi que les contrôles mécaniques.
- Contrôles étendus aux 605 clauses après ces constats : jetons (`lint.py`, 0 résidu hors faux positifs : « après » des clauses d'ordre, numéros de ligne de tableau de §0), mots du résumé absents des lignes (`lint2.py`, résidu = mots de gabarit « Essai », « Composant », « Constat »), ids cités en notes (aucun inexistant), obligations (aucune inconnue du catalogue), couverture de chacune des 13 obligations du catalogue qui touchent §16 à §22.
- Les 420 autres clauses (605 − 185) n'ont pas été relues une à une contre le contrat après les contrôles mécaniques.

## 11. Ce qui n'a pas été fait

- Pas de lecture de `ROTATION-CERTIFICATS.md`, `docs/testing/TESTING.md`, ADR-002/005/008, `OPERATOR-TOOLING.md`, `AGENTS.md`, `renouvellement-psk-design`, ni du code Rust : les renvois vers eux ne sont pas résolus ; les noms de code cités par §22 et le préambule (`aether::ml_dsa`, `aether::random`, `helios-api`…) ne sont pas vérifiés contre le code.
- Pas de revue indépendante de ce lot ; les rattachements `obligations` sont des propositions (les `HYP-*` et `MEN-*` ne sont pas rattachés ; contrôle exécuté : toute obligation du catalogue dont la colonne « Contrat » touche §16 à §22 est rattachée à au moins une clause).
- §17.1 : la propriété, le mécanisme et la condition sont relevés dans la `note` de la clause de chaque ligne, non dans trois clauses distinctes ; le tableau du §5 relie chaque ligne aux clauses du corps citées en `note`, sans analyse de leur suffisance.
- Les verdicts et la description des défauts v4 de §0 (colonnes « Défaut v4 », « Verdict », « Constat ») ne sont pas inventoriés ; la seconde revue (introduction, constat C) et la phrase d'ouverture de la revue du canal de libération sont de l'historique pur.
- Le script ne détecte ni un résumé qui change une borne, une modalité ou un quantificateur, ni un intervalle trop large, ni l'omission d'une exigence. La couverture par ligne (91,0 % sur l'ensemble du contrat) est gonflée par les intervalles qui se chevauchent et par l'élargissement des puces de §20.
- Les déclarations d'état sans date dans le texte sont notées « non daté » (la date de l'en-tête est périmée, §4) ; les « équivalents » cités en `note` sont des rapprochements de sens, non des preuves d'équivalence.
- Pas de push, pas de build, pas d'outil de preuve.
## 12. Corrections après revue B04b (REVIEW-B04b.md, « accepté sous corrections listées »)

Aucun id n'est renuméroté ; aucune clause n'est ajoutée ; script : 0 erreur (répertoire entier et chaque fichier). Constat → action :

| Constat | Action (ids touchés, nombres) |
| --- | --- |
| B1 et A2 : état d'implémentation présenté comme exigence | Les 220 clauses de `clauses-00.yaml` ont été reprises une par une contre les lignes 1-337. 97 clauses du préambule (lignes 3-227) passent en `rationale-only` / `is` (avant : definition/is 25, error/must 5, format/is 1, ordering/must 3, parameter/is 6, prohibition/must-not 7, requirement/must 49, state/is 1) ; la valeur ou la condition reste dans le `summary` ; leur `note` dit « Reclassé après revue B04b » et signale le doute quand la phrase est au présent prescriptif (« doit », « refuse », « jamais »). Y compris tout le bloc « Choix d'implémentation que ce texte ne fixait pas » (l. 131-154), C-P-18, -26, -70, -80, -99 et les rapports de correction cités par A2 ; les clauses du §0 sont conservées (voir les constats contestés). C-P-101 devient « équivalent partiel » (C-11.1-34). README §8 distingue les règles devenues états des déclarations d'état. |
| A1 : date 2026-08-09 attribuée | 100 notes disent désormais « non daté » avec la raison (en-tête de la ligne 231 périmé, amendements du 2026-10-27 et du 15 novembre 2026) ; les amendements gardent leur date et leur ligne (l. 111, 121, 159, 177, 196, et la phrase l. 104-105) ; C-21-63 et C-21-64 corrigés ; README §1 point 7, §4 (point sur la date de la note) et §11 reformulés. |
| A3 : condition « chemin dégradé » perdue | C-20.2-21 et C-20.2-22 : « Sur un chemin dégradé, un renouvellement qui n'y aboutit pas… » ; `lines` [2987, 2991] (le chemin dégradé est l. 2987). |
| A4 : `quote` qui ne porte pas l'énoncé | C-20.2-18 (l. 2986), C-20.1-30 (l. 2883), C-20.1-60 (l. 2918), C-20.1-68 (l. 2926), C-P-145 (l. 217 ; id de la puce « challenge unique par connexion »). |
| M10 et intervalles élargis de §20.1/§20.2 | Chaque intervalle a été resserré quand la tête de puce n'apporte rien au sujet ; 7 clauses ont retrouvé leur intervalle d'origine ; 55 clauses de §20 gardent la tête de puce (le sujet n'est que là) et portent la `note` « Intervalle partagé avec <ids> » ; C-20.2-07 à -18 ([2977, …]) et les puces « en place » (C-P-125 à -150, [203, N]) sont dans le même cas et le disent. |
| M1, M2, M5 (modalités §16-§22) | C-16-14 : `prohibition` / `must-not` (« est un défaut » lu comme non-conformité) ; C-17.2-06, -07, -08 : `requirement` / `must` (rôle énoncé au présent) ; C-21-38 : `state` / `is`. |
| M3, M4 | C-P-161 : `definition` / `is` ; C-P-50 et C-P-56 : `security-claim` / `is` (non-revendications). |
| M6 | C-21-16, -17, -20, -36, -52 : `note` qui signale la lecture « présent normatif » (README.md §1.5). |
| M8 | C-20.1-86 : équivalents corrigés (C-12.2-33, C-21-17 ; C-06.1-16 et C-04.5-40 ne disent pas la même chose). |
| M9 | `quote` portée sur la ligne de la valeur : C-P-47 (4096), C-P-52 (32), C-P-90 (2^53), C-P-146 (90 s), C-20.2-28 (300 s), C-20.2-34 (4032/4896), C-20.2-38 (1200). Contestés : C-P-87, C-20.1-89, C-20.2-41 (voir ci-dessous). |
| M12 | C-P-101 retirée des énoncés « seuls » (§8). |
| M14 | `check_index.py` : un `section` entier (`0` non quoté) donne l'erreur « section must be a quoted string, got 0 (write section: '0', not 0) » au lieu d'un plantage ; sorties inchangées sur `clauses-01-10.yaml` et `clauses-11-15.yaml` (comparaison à la version de départ) ; test exécuté sur une copie altérée. |
| Ambiguïté manquante | §4 : les lignes 2657-2660 de §17.1 ne sont pas conditionnées au mode `ml_kem` (C-10-11) ; ajoutée. |

**Constats contestés (avec la raison).**

- M7 (modalités du tableau de §0) : chaque ligne reprend la modalité de l'équivalent du corps (C-00-02 `must` comme C-12.1-01 ; C-00-24 `is` comme C-11-02 ; C-00-14 `error`/`is` comme C-05.3-02) ; la `note` le dit ; les différences viennent du corps, non de l'index. Rien n'est changé.
- M9 pour C-P-87 : « 300 s » est dans l'intervalle (l. 138) et dans la phrase précédente ; l'énoncé propre de la clause est « jamais à l'échéance » (l. 139), qui n'existe que sur cette ligne. C-20.1-89 : la puce « 80 % de la durée ou du plafond de 100 Gio » court sur deux lignes ; 80 % est dans la citation, 100 Gio à la ligne suivante, dans l'intervalle. C-20.2-41 : « 35 secondes » est dans la tête de la puce, dans l'intervalle ; la citation porte l'énoncé propre (l. 3013).
- M11 (dates d'amendement dans les `summary`) : la consigne de cette revue garde le contenu dans le `summary` ; la date et sa ligne sont dans la `note` de chaque clause d'amendement.
- M13 (distinction machine « essai à exécuter » / « comportement exigé ») : le schéma n'a pas de champ pour cela ; le préfixe du résumé reste l'indice (README §1 point 3). Non modifié.
- A2, périmètre : la revue en liste environ 50 clauses ; la règle appliquée (lignes 3-227) en reclasse 97, parce que la même raison vaut pour chacune. Les clauses du §0 (tableau des 20 lignes, constats A à N, canal de libération) ne sont pas des rapports de livraison : elles disent le traitement normatif de la v5 (`note` : équivalent dans §1 à §22) ; maintenues.

**Relecture de §20 (159 clauses : C-20-01 à -02, C-20.0, C-20.1, C-20.2), une par une contre le contrat.** Les 95 clauses non encore relues ont été lues (résumé, citation, intervalle, modalité, note) puis les 64 autres reprises ; défauts trouvés par catégorie :

- `quote` qui ne porte pas l'énoncé : 6 (C-20.1-30, -60, -68 ; C-20.2-18 ; plus C-20.2-26 et C-20.2-36, non relevées par la revue : la citation était sur la tête de puce, l'énoncé à la ligne suivante) ;
- `quote` sans la valeur du résumé : 3 en §20 (C-20.2-28, -34, -38) et 4 en partie B (C-P-47, -52, -90, -146) ;
- condition perdue : 2 (C-20.2-21, -22) ;
- note : 1 (C-20.1-86, équivalents faibles) ;
- intervalle : tous les intervalles élargis revus (voir plus haut) ;
- valeur numérique fausse, modalité inversée, ancre fausse, omission d'exigence : 0.

**Décompte des `kind` de `clauses-00.yaml`, avant → après** (220 clauses) : definition 49 → 23, error 7 → 2, format 2 → 1, ordering 4 → 1, parameter 9 → 3, prohibition 9 → 2, rationale-only 64 → 161, requirement 74 → 24, security-claim 1 → 3, state 1 → 0.

