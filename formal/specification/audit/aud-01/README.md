---
task: AUD-01
batch: B03
repo_sha: 6877f0b6dbc2e1e258cfe24c0c7c667245f83c82   # tête du worktree au début des corrections (branche formal-v5/aud-01-b03, revue B03 incluse) ; contrat lu à la baseline_revision fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # section Obligations seule (lignes 202-313)
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/audit/aud-01/REVIEW-B03.md   # revue indépendante, lue en entier
    git_blob_or_sha256: 1158b84d8b86860b76fcc6a3c06a455d03d7cb2a
  - path: formal/TASK-REGISTRY.yaml   # baseline_revision
    git_blob_or_sha256: 3c138a4a852f7543dcb45025c21ffcf61055ac64
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-01/check_index.py
bounds: n/a (lecture intégrale et manuelle des lignes 338-1508 du contrat ; aucun outil de preuve, aucun build)
verdict: ouverte
limits: >-
  Inventaire de la première moitié (§1 à §10) seulement ; revu une fois (REVIEW-B03.md, accepté sous corrections), corrections appliquées mais non re-vérifiées par le relecteur ;
  §11 à §22 relèvent de B04. Le contrôle mécanique garantit l'exactitude des ancres et des citations,
  pas l'exhaustivité ni la fidélité des résumés. Rattachements aux obligations : propositions non validées.
  Reprise possible : relecture par échantillonnage par un relecteur distinct, puis B04.
reviewer: relecteur indépendant de REVIEW-B03.md (distinct du producteur) ; re-vérification des corrections à demander
artifacts: n/a (aucun artefact hors Git)
---

# AUD-01 / B03 : index des clauses du contrat v5, §1 à §10

Fichiers : `clauses-01-10.yaml` (l'index), `check_index.py` (contrôle), ce `README.md`.
Source : `docs/specification/NEGOCIATION-DE-CLE-V5.md` à la baseline `fced071d` (3145 lignes) ; périmètre lu
intégralement : lignes 338 à 1508 (`## 1.` à la fin de `## 10.`). Toutes les ancres de lignes sont celles de la baseline.

## 0. Index complet du contrat (consolidation à la clôture d'AUD-01)

L'index couvre tout le contrat v5 à la baseline `fced071d` : 1787 clauses.

| Fichier | Périmètre | Clauses | README de la partie | Revue |
| --- | --- | --- | --- | --- |
| `clauses-00.yaml` | lignes 1 à 337 : préambule (`C-P-nn`) et §0 (`C-00-nn`) | 220 | [README-16-22.md](README-16-22.md) | [REVIEW-B04b.md](REVIEW-B04b.md) |
| `clauses-01-10.yaml` | §1 à §10 | 535 | ce fichier | [REVIEW-B03.md](REVIEW-B03.md) |
| `clauses-11-15.yaml` | §11 à §15 | 647 | [README-11-15.md](README-11-15.md) | [REVIEW-B04a.md](REVIEW-B04a.md) |
| `clauses-16-22.yaml` | §16 à §22 | 385 | [README-16-22.md](README-16-22.md) | [REVIEW-B04b.md](REVIEW-B04b.md) |

Les trois parties sont « acceptées avec réserves ». Règles de lecture
communes, issues des revues, à appliquer par tout lot aval :

1. Ne jamais filtrer sur `must` seul. Filtrer aussi sur `kind` : une entrée
   `is` de `kind` `parameter`, `format`, `definition`, `state` ou `ordering`
   peut porter une valeur ou un comportement contractuel.
2. `clauses-00.yaml` ne se lit pas par `kind` ni par `modality` : le préambule
   est fait de déclarations d'état. Les règles sont dans le corps (ids en
   `note`), sauf 12 règles qui n'existent que dans le préambule et 19 qui n'y
   existent qu'en partie ; leur `note` dit « statut normatif non tranché ».
   Liste au README-16-22.md §8.
3. En §20, `requirement` signifie « essai à exécuter » ; le comportement exigé
   est dans le corps.
4. Quand un intervalle `lines` est partagé entre plusieurs clauses, la `quote`
   discrimine.
5. Le champ `obligations` est une proposition, validée par `AUD-03` seulement
   pour les lignes du §17.1. `HYP` et `MEN` ne sont pas rattachés.
6. Trois numérotations d'étapes coexistent dans le contrat (§1, §11.2,
   §13) ; ne pas figer dans un modèle un ordre que le contrat ne tranche pas
   (README-11-15.md, points 36 à 38).
7. Une part des entrées n'a subi que les contrôles mécaniques (environ 20 %
   en §1 à §10, environ 470 entrées en §11 à §15). Avant de fonder un énoncé
   de propriété sur une clause, rouvrir le contrat à ses `lines`.

Les ambiguïtés et tensions du contrat sont numérotées dans chaque README de
partie (32, 38 et 68 points) : matière de `AUD-04` et `AUD-05`.

## 1. Mode d'emploi de l'index

1. Chaque entrée de `clauses` est une clause : `id` (`C-<section>-<nn>`, numérotation par sous-section dans l'ordre du texte), `section`, `lines`, `quote`, `kind`, `modality`, `actor`, `summary`, `refs`, `obligations`, `note` (facultatif).
2. Pour retrouver une clause depuis un énoncé : repérer la section (titres `##`/`###`), filtrer `section` dans le YAML, puis lire `summary` ; `lines` donne l'intervalle exact dans le contrat à la baseline (`git show fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md`).
3. `quote` est un extrait verbatim d'une seule ligne comprise dans `lines` : il permet de rechercher la clause par grep dans le contrat. Quand la clause est une ligne de tableau, `quote` est la ligne du tableau.
4. Un intervalle `lines` peut chevaucher celui d'une clause voisine : une phrase portant plusieurs exigences indépendantes a été scindée en plusieurs clauses qui partagent des lignes (et parfois la même `quote`).
5. Modalités (convention de lecture exacte) : `must` / `must-not` signifient « présent normatif du contrat » : l'énoncé prescrit ou interdit un comportement, une valeur ou un format, que le contrat emploie une forme impérative (« doit », « interdit ») ou un indicatif à valeur normative (« la gateway refuse », « n'est jamais »). `must` ne signifie donc pas « formulation impérative » ; un lot aval qui filtre sur la modalité doit le savoir. `is` est réservé aux définitions, paramètres, formats et constats ou descriptions de conception, et à tous les `security-claim` (revendications, jamais `must`/`must-not`, contrôlé par le script). Aucune `requirement` n'est en `is` et toute `prohibition` est en `must-not` (contrôlé). Un énoncé qui mêle une partie positive et une négation prescriptive est scindé. En cas de doute réel, la modalité la plus faible est retenue (souvent avec reclassement en `definition`) et une `note` le dit. `kind: ordering` est en `must`. `should` n'est jamais utilisé (le contrat n'a pas de « devrait ») ; `may` n'apparaît que pour les « peut » / « admis » du contrat (3 entrées).
6. `refs` ne contient que les renvois `§N` littéralement présents dans les lignes de la clause (calculés mécaniquement).
7. `obligations` est une PROPOSITION de rattachement au catalogue (section `## Obligations` de `VERIFICATION-FORMELLE-NEGOCIATION-V5.md`) ; elle n'est ni validée ni exhaustive ; les identifiants `HYP-*` et `MEN-*` n'ont pas été rattachés.
8. `note` consigne des faits (ambiguïté, quantificateur implicite, terme non défini, tension apparente, valeur répétée) sans arbitrage ; les points transversaux sont numérotés au §4 ci-dessous.
9. Les lignes de tableau de moins de 30 caractères (19 cas, voir la sortie du script) ont pour `quote` la ligne entière : aucune citation de 30 caractères n'existe sur une seule ligne ; le script les accepte uniquement quand la ligne entière est plus courte que 30 caractères. Le tableau 3.1 (7 lignes courtes) forme une seule clause.
10. Contrôle : `python3 formal/specification/audit/aud-01/check_index.py [répertoire ou fichiers]` depuis la racine du dépôt (schéma, ids, ordre des débuts de lignes, bornes, citation littérale à la baseline, section, cohérence kind/modality, avertissements de lien summary/lines, statistiques, couverture). Les ids ajoutés après revue prennent le prochain numéro libre de leur sous-section : l'ordre des ids peut différer de l'ordre des lignes, le fichier est trié par lignes. Le YAML a été produit par un générateur local non versionné ; seul le YAML fait foi.

**Réserves de la revue (avis final, `REVIEW-B03.md`), à appliquer par tout lot aval.**
Ne jamais filtrer sur `must` seul : une entrée `is` de `kind` `parameter`,
`format`, `definition`, `state` ou `ordering` peut porter une valeur ou un
comportement contractuel. Relire le contrat avant de conclure à l'absence
d'exigence pour C-01-06, C-01-12, C-04.4-05, C-09.1-08 et C-09.2-08. Environ
20 % des entrées n'ont subi que les contrôles mécaniques. Le champ
`obligations` reste une proposition.

## 2. Statistiques (sortie du script, telle quelle)

```text
clauses: 535
by section: 1=31, 2.1=8, 2.2=8, 3.1=1, 3.2=4, 3.3=9, 3.4=38, 4.1=39, 4.2=17, 4.3=39, 4.4=10, 4.5=46, 5.1=4, 5.2=8, 5.3=17, 6.1=23, 6.2=4, 7.1=24, 7.2=18, 7.3=2, 7.4=3, 7.5=46, 7.6=24, 8=33, 8.1=3, 8.2=3, 8.3=2, 8.4=7, 9=6, 9.1=19, 9.2=10, 10=11, 10.1=4, 10.2=14
by kind: assumption=2, definition=78, error=23, format=84, ordering=14, parameter=90, prohibition=57, rationale-only=16, requirement=134, security-claim=34, state=3
quotes under 30 chars (entire short line): 19
scope lines 338-1508: non-blank covered 846/948 = 89.2%
uncovered ranges over 25 lines: none
WARN C-10.1-01: no significant summary word found in lines 1458-1458
warnings: 1
errors: 0
```

## 3. Lignes sans clause et justification

Aucune plage de plus de 25 lignes consécutives n'est non couverte. Les lignes non vides non couvertes (102 sur 948) sont toutes sans contenu normatif propre :

- titres de section et de sous-section (`##`, `###`, `####`) : 338, 408, 410, 425, 444, 446, 458, 470, 489, 542, 544, 606, 631, 706, 733, 804, 806, 821, 845, 882, 884, 906 (« Règles normatives : » est une amorce), 939, 949, 951, 1002, 1037, 1053, 1067, 1150, 1195, 1253, 1274, 1300, 1319, 1351, 1364, 1369, 1384, 1421, 1437, 1455, 1466 ;
- en-têtes et séparateurs de tableaux : 343-344, 353-354, 448-449, 495-496, 546-547, 592-593, 608-609, 735-736, 854-855, 963-964, 997-998, 1014-1015, 1134-1135, 1197-1198, 1215-1216, 1489-1490 ;
- balises de blocs de code (` ``` `) : 679, 687, 813, 825, 827, 829, 831, 833, 835, 837, 839, 895, 904, 1078, 1081, 1102, 1240, 1395, 1406, 1457, 1460, 1468, 1479 ;
- fin de renvoi sans énoncé propre : 775 (« [§12.4](…) dit pourquoi. ») ;
- amorces de listes sans énoncé propre : 412 (« Le protocole fournit : »), 427 (« Le protocole ne fournit pas : »), 1444 (« Soit : »).

Les blocs de code et exemples sont couverts par une clause de format (JSON des enveloppes 5.2, structure des messages, octets signés 8.1 à 8.4, engagement 9.1, `salt`/`info` 10.1-10.2) ; aucun exemple n'a été écarté. Aucune plage n'a été jugée « justification pure » : les paragraphes de justification qui énoncent une contrainte ou une revendication ont été relevés (`kind: rationale-only`, 16 clauses).

## 4. Ambiguïtés, valeurs divergentes et tensions repérées (sans arbitrage)

Matière pour AUD-04/05. Les ids renvoient à `clauses-01-10.yaml`.

1. `confirmation_timeout_secs` : la table 7.2 dit « strictement positif » (C-07.2-10, l. 1024) alors qu'Orion n'accepte que `[1, 45]` s (C-07.2-14, l. 1030 ; C-04.5-12, l. 748 : « 45 secondes, refusé hors borne »). Le tableau 4.5 n'indique pas la borne basse. Le contrat de signature 8.3 (C-08.3-01) porte la valeur en `u32`.
2. Représentations filaires : 4.1 (C-04.1-22, l. 577-583) impose base64 / hexadécimal canoniques et refuse toute autre représentation ; 5.1 (C-05.1-03, l. 817-818) dit que `[u8; 16]`, `[u8; 32]` et `Vec<u8>` sont des tableaux d'entiers JSON (C-05.1-04 : clés et signatures en chaînes base64). La canonicité des tableaux d'entiers n'est pas énoncée.
3. Code d'erreur d'une représentation non canonique : 4.2 (C-04.2-16, l. 626-628) dit « refus `rejected` » pour une entrée cryptographique non canonique ; 5.3 (C-05.3-03, l. 856) réserve `protocol` aux « trame, encodage ou version invalides » avant authentification ; 4.1 (C-04.1-26) refuse « toute représentation différente » sans nommer de code.
4. Moment et code des « erreurs de protocole » après mTLS : un second flux (C-04.1-18, l. 567) et un second `challenge_request` (C-06.1-09, l. 912-914) ferment la connexion sans que le code public soit nommé ; `protocol` est défini « avant toute authentification » (C-05.3-03) alors que ces cas surviennent après le mTLS et avant l'authentification applicative.
5. Périmètre de `rejected` : « tout refus avant installation du slot » (C-05.3-04, l. 857) face à `internal` « après authentification, à l'installation du slot ou après » (l. 858) ; la liste de causes de `rejected` (C-05.3-06, l. 860-863) n'inclut pas les dépassements de budget de débit ni les refus de 4.5. Les dépassements de limites (C-04.5-05, -06, -07) n'ont pas de code nommé.
6. Indistinguabilité de `rejected` : revendiquée « par le code ou la forme de la réponse » (C-05.3-07, l. 863-864) mais l'uniformité « ne prétend pas rendre les coûts strictement constants » (C-05.3-11, l. 873-874) ; la portée (observables couvertes) n'est pas définie.
7. Statuts HTTP du `release` : 7.5 affirme qu'ils « ne révèlent jamais l'état du slot » (C-07.5-33, l. 1132) mais distingue `401` (source non résolue), `403` (identité/certificat/signature) et `500` (échec d'écriture ou de transition) (C-07.5-36, -37, -40, l. 1138-1142).
8. Aléa, contraintes de reseed : 4.3 exige un reseed `<= 2^20` générations (C-04.3-23), après chaque fork (C-04.3-34) et avant toute clé privée (C-04.3-35), et `prediction_resistance = true` pour une clé privée (C-04.3-24, l. 682-686) ; l'état en tête du document (l. 71-98, hors périmètre B03) déclare que le reseed avant chaque clé privée et la résistance à la prédiction par appel « restent une limite connue » et cite un reseed toutes les 4096 générations.
9. Délais : `server_challenge` valide 45 s (C-04.5-02), délai de confirmation 45 s (C-04.5-12), `expires_in_secs: 45` en exemple (C-06.1-05) ; durée absolue 90 s « non renouvelable » (C-04.5-13) ; la somme des délais de phase 10 + 5 + 15 + 45 = 75 s et la relation avec les 90 s ne sont pas énoncées. « Retry » n'est pas défini dans le périmètre.
10. Idle timeout QUIC 50 s (C-04.5-14) avec « keep-alive QUIC : aucun » (C-04.5-20, l. 756) et un délai de confirmation pouvant atteindre 45 s : la marge n'est pas discutée (la micro-coupure du renouvellement est dite traversée « grâce à » ces 50 s, C-07.6-18, l. 1186-1188).
11. Fenêtres de limitation : « 8 par fenêtre de 60 secondes » par adresse et par identité (C-04.5-05, -06) sans préciser fenêtre glissante ou fixe ; « IPv4 ou préfixe IPv6 `/64` » pour la clé de comptage.
12. Taille de trame : 4.1 « taille maximale d'une trame 65536 octets » (C-04.1-08, l. 555), 5.1 « longueur autorisée de 1 à 65536 octets inclus » (C-05.1-02, l. 815) et fenêtre `196620` = 3 x (4 + 65536) (C-04.1-19, l. 570-572) : l'en-tête de 4 octets est inclus ou non selon l'endroit. Le « facteur deux et demi » de 64 Kio sur ≈ 23 Kio (C-04.1-35, l. 599) est approximatif (65536 / 23552 ≈ 2,8).
13. Fraîcheur du PSK par le nonce client : « n'obtiendrait jamais deux fois le même PSK » (C-07.1-20, l. 990-993) est énoncé sans restriction au mode `ml_kem`, alors qu'en `static_psk` le slot reçoit toujours la valeur configurée (C-09.1-13, l. 1415).
14. PSK statiques multiples : 9.1 parle des « PSK statiques configurés pour ce pair » et d'un recalcul « pour chacun » (C-09.1-11, l. 1410-1411) ; 4.2 et le reste du contrat parlent d'un PSK statique ; le choix du PSK installé en cas de correspondances multiples n'est pas dit (C-09.1-13).
15. Refus d'un PSK statique mal formé : « une gateway dont un pair porte un PSK mal formé ne démarre pas » (C-09.1-03, l. 1373) ; le comportement au rechargement à chaud (cité en 3.3, C-03.3-07) n'est pas dit.
16. Validité temporelle du certificat PQ : « période de validité courante, par comparaisons vérifiées sans soustraction » (C-03.4-32, l. 528-529) ; l'unité de `not_before_unix`/`not_after_unix` n'est pas précisée (C-03.4-10) ; l'application de la dérive de ±30 s (C-04.5-01) à ce contrôle n'est pas dite ; 825 jours n'est converti en aucune unité.
17. Encodages non définis dans le périmètre : valeurs de `role:u8` (C-08.1-01) ; `mode:u8` de 8.2 n'est relié à `mode_security_level` (0x01/0x02, C-10.2-06, -07) que par la phrase de 10.2 (C-10.2-05, l. 1486-1487).
18. Liaisons des signatures : la confirmation et le commit signent uniquement version, challenge et `transaction_id` (C-08.4-01, -03) ; la réponse ne signe pas `server_name` (C-08.3-01) ; la requête signe `certificate_fingerprint` et non la clé publique ML-DSA elle-même (C-08.2-01). Faits relevés, non commentés par le contrat.
19. `client_wg_public_key` « clé WireGuard valide » (C-07.1-06, l. 969) : « valide » n'est pas défini en 7.1 (4.1 : 32 octets décodés, canonique) ; le traitement d'une clé de faible ordre n'est pas énoncé dans ce périmètre.
20. Classement « tunnel » en 7.6 : VIP « `/32` IPv4 ou `/128` IPv6 » (C-07.6-07, l. 1166) face à « l'unique VIP `/32` » en 7.5 (C-07.5-15, l. 1105-1107). L'« erreur publique générique » reçue dans les autres cas (C-07.6-10, l. 1171) n'est pas nommée.
21. Nombre de reprises : « bornée à trois tentatives » (C-02.2-02, l. 431-433, renvoi §12.5) ; 7.6 dit qu'un renouvellement qui échoue « est retenté dans le tunnel » (C-07.6-14, l. 1177) sans borne ; 4.5 n'a pas de paramètre correspondant.
22. Seuils de vivacité : 150 s côté Orion, 300 s côté gateway, 180 s pour la session WireGuard, 120 s de rekey (C-04.5-26 à -29, l. 763-775) ; les valeurs de 120 et 180 s sont celles de WireGuard et non fixées par le contrat ; 2.2 (C-02.2-03, l. 434-437) cite « cinq minutes » (300 s).
23. Attente d'Orion sur le `release` : « au plus deux secondes » (C-07.5-29, l. 1126-1128) ; absente du tableau 4.5. Le corps du `release` est borné à 32 Kio (C-04.1-38, l. 604 ; C-07.5-11, l. 1089 ; C-07.5-38, l. 1140) : répété à trois endroits avec la même valeur.
24. Plafond de 100 Gio (C-04.5-17) : « Gio » non défini ; « constante non signée » n'est pas explicité ; seuil de renouvellement à 80 % avec mention d'un 90 % historique avant le 2026-10-09 (C-04.5-18, l. 754) ; 24 h apparaît en 4.5, 7.2 (`86400`) et dans « retrait ferme » (C-04.5-16, -19 ; C-07.2-11).
25. Rejet des valeurs nulles : « identifiant, nonce ou challenge entièrement nul est refusé à la réception » (C-04.3-30, l. 698-700) ; 7.1 ne l'écrit que pour `transaction_id` (C-07.1-04) et pas pour `client_nonce` ni `gateway_nonce` ; 3.4 impose une série de certificat non nulle (C-03.4-04).
26. Nombre et gestion du challenge : « challenges vivants par connexion 1 » et « demandes de challenge par connexion 1 » (C-04.5-03, -04) ; règle 7 de 6.1 : un refus « ferme la connexion et détruit le challenge » (C-06.1-18, l. 925) ; 5.3 : la gateway ferme la connexion après tout `rejected` (C-05.3-12, l. 874-875) : cohérents, mais la phase de destruction à expiration n'est décrite qu'en C-06.1-11.
27. Profil `classic` ambigu : un profil `classic` portant un champ de négociation Helios est « ambigu et refusé » (C-01-21, l. 380-383) ; ni le moment (import, chargement, connexion) ni le code d'erreur ne sont donnés.
28. Domaine de signature : la table `ctx` de 8 inclut trois types d'enrôlement (C-08-18 à -20, l. 1223-1225) dont les formats relèvent du §15 (B04) ; le préfixe de domaine du message `M` est dit « ce même domaine » (C-08-21) sans que les formats §15 soient encore lus.
29. Ancre de confiance côté profil : « le profil épingle la CA déjà confirmée hors bande » (C-03.4-19, l. 514) et « conserve au plus une leaf gateway active et une suivante » (C-03.4-20) renvoient à ROTATION-CERTIFICATS.md, hors contrat et non lu.
30. Statut de l'élimination du rejeu : 2.1 (C-02.1-05, l. 420) revendique l'« élimination » du rejeu authentifié ; 6.2 (C-06.2-01 à -03) relègue le cache à la défense en profondeur ; 7.1 (C-07.1-18) précise que `client_nonce` n'est pas contrôlé ; la portée « rejeu authentifié » n'est pas définie (dont après redémarrage ou sur une autre gateway).

31. Port du `release` : le bloc de la l. 1079 fixe `:8080` (C-07.5-05) alors que l'adresse « vient de `heliosd_url` » (C-07.5-07, l. 1083) ; le contrat ne dit pas que le port est celui de l'URL, ni que 8080 est une valeur normative ; ce port est absent du tableau 4.5. (Relevé par la revue.)
32. Référence de l'horloge de la dérive de ±30 s : elle est citée pour `timestamp_unix` (C-04.5-01 l. 737, C-07.1-11 l. 974, C-10.2-10 l. 1497) sans définir quelle horloge sert de référence ni qui compare ; 10.2 dit seulement que l'horloge de la gateway sert au contrôle de fraîcheur. Distinct du point 16 (certificat). (Relevé par la revue.)

Total : 32 points.

## 5. Énoncés normatifs repérés hors périmètre (lignes 1 à 337), non inventoriés (B04)

Les lignes 1-337 ont été lues pour repérer les énoncés qui n'existeraient pas ailleurs ; liste à vérifier par B04 :

- l. 71-98 : limites d'implémentation du fournisseur d'aléa (`aether::ml_dsa` exige un `ctx` non vide, refuse un contexte vide, d'un autre type, un NUL ou un octet non imprimable et un message sans son domaine ; `aether::random` sans état DRBG, source `aws_lc_rs::rand::SystemRandom`, CTR-DRBG-AES-256 sans DF, reseed toutes les 4096 générations, réinstanciation après fork ; bannière de démarrage ; CAVP/ACVP hors périmètre ; résistance à la prédiction par appel et reseed avant chaque clé privée = limite connue) ;
- l. 99-101 : migration, tout certificat PQ émis avant l'introduction du `ctx` cesse de vérifier, le parc est ré-émis (`heliosd init-key-negotiation --rotate`) ;
- l. 102-109 et 196-201 : renouvellement spécifié le 2026-10-09 (déclenchement à 80 %), essai bloquant du §20.0 levé par décision, recette V1 (20 renouvellements consécutifs sous trafic, noyau Linux et WireGuard-NT, chemin sain puis dégradé) à exécuter, repli de §12.3 si V1 échoue ;
- l. 111-157 : amendements d'enrôlement (F14 ; choix d'implémentation : domaine de confiance requis, registre `~/.helios/enrollment-invitations` / `HELIOS_ENROLLMENT_REGISTRY`, tolérance d'horloge de 300 s à l'ouverture de la fenêtre seulement, `client_pq_certificate` en base64 du JSON de la leaf, refus des flottants et entiers au-delà de 2^53, identité scellée `enrollment-<request_id>`, document sans demande en attente affiché en brouillon non vérifié, point 4 du §15.3 appliqué strictement sans acceptation de transition de rotation entre invitation et document) ;
- l. 159-175 : état `revoked` (priorité 1 du §11.1 portée par le sérialiseur du slot, balayage toutes les 10 s, génération incrémentée, état terminal jusqu'à réadmission) ;
- l. 177-194 : retrait de la valeur `classic` de `ProtectionMode` (message v5 nommant `classic` échoue au décodage ; pair ordinaire sans plancher ; un pair qui négocie doit avoir un plancher et une identité PQ ; fichiers antérieurs refusés ou réécrits ; `mode_id` 0 lu comme `ml_kem`, écrit 2) ;
- l. 203-227 : liste de ce qui est « en place » (valeurs reprises : 90 s, `/64`, etc.) ;
- l. 245 : « les noms de structures et de fonctions cités sont ceux qu'attend le code Rust » ;
- l. 254-275, 287-294, 327-336 (tables de §0) : traitements v5 et constats G à N, dont les énoncés suivants sans équivalent identifié dans §1-§10 : « la révocation domine » (H, l. 330), « retrait ferme à 24 h, la fenêtre de renouvellement est incluse » (M, l. 335), « le commit exige aussi une progression du handshake observée par la gateway après la pose » (G, l. 329) ;
- l. 296-319 : vivacité sur le plan de données ; `release` via l'API interne, « une déconnexion brutale ou un tunnel déjà mort retombe sans reprise sur la récupération à 300 secondes » (l. 318-319).

## 6. Renvois vers §11 à §22 rencontrés et non résolus

Renvois présents dans le périmètre (ligne : cible) : l. 433 : §12.5 ; l. 437 : §12.4 ; l. 540 : §19 ; l. 718 : §18 ; l. 753 : §12.3 ; l. 775 : §12.4 ; l. 1087 : §12.4 ; l. 1123 : §11.1 ; l. 1148 : §12.4 ; l. 1174 : §14 ; l. 1185 : §11 ; l. 1187 : §12.3 ; l. 1193 : §20.2 ; l. 1434 : §16. Renvois indirects sans symbole `§` (sections nommées) : états/rollback/point de non-retour (§11, 7.4, 7.5), vieillissement/récupération/redémarrage (§12), plancher (§14), enrôlement (§15, ctx de 8), hygiène mémoire (§16), rôle de l'horodatage (§17.2 cité hors périmètre en l. 259), fin des chemins hérités (§19). Aucun n'a été résolu ; ils sont à traiter avec B04.

## 7. Ce qui n'a pas été fait

- Pas de lecture de §11 à §22, ni de `ROTATION-CERTIFICATS.md`, ADR, ni du code Rust ; aucun renvoi résolu.
- Pas d'inventaire des énoncés des lignes 1-337 (listés au §5 seulement).
- Les rattachements `obligations` sont des propositions ; les obligations `HYP-*` et `MEN-*` du catalogue n'ont pas été rapprochées ; `ENR-04` (hors §1-§10) n'apparaît dans aucune clause ; `VIE-08` est proposée sur C-01-22 et C-07.6-01 depuis la revue de §1-§10.
- Aucune revue indépendante ; les résumés n'ont été relus que par le producteur (contrôle mécanique des citations et des ancres seulement).
- Modalités : `should` n'est jamais utilisé et `may` ne l'est que 3 fois (convention au §1.5) ; les constats de conception sont en `is`.
- Les clauses de forme (`format`) des structures binaires résument les champs ; l'ordre exact des octets signés est celui du bloc cité (lignes `lines`), non recopié intégralement dans `quote`.

## 8. Corrections après revue (REVIEW-B03.md, « accepté sous corrections »)

Les ids existants sont inchangés ; les 32 clauses ajoutées portent `note: ajoutée après revue B03` et le prochain numéro libre de leur sous-section. Résultat : 534 clauses, 0 erreur, 1 avertissement (C-10.1-01, voir plus bas). Compteurs : 32 entrées ajoutées ; 172 entrées existantes modifiées, dont 126 pour `kind` ou `modality` (A8), 45 pour `lines`, 36 pour `summary`, 8 pour `quote`, 7 pour `obligations`.

**Bloquants**
- B1 : C-03.4-36 : `lines` [535, 536], `quote` = « signature ML-DSA-87 préfixée par sa longueur `u32`. Elle est représentée en » ; C-03.4-35 ramenée à [533, 535].
- B2 : C-07.6-16 : `lines` [1182, 1182], `quote` sur la ligne 1182.
- B3 : C-07.5-29 : `lines` [1127, 1128], `quote` = « attend au plus deux secondes, journalise « demandé »… » ; C-07.5-30 [1128, 1128] ; C-07.5-31 [1128, 1129].
- B4 : ajout C-04.5-44 (`security-claim`, l. 788-790, ETAT-05, OBS-03).

**À corriger**
- A1 : C-03.2-04 : `lines` [467, 468].
- A2 : C-04.4-08 : résumé limité à l'ajout de `ml-dsa-87` ; la conséquence d'un remplacement est portée par l'ajout C-04.4-10 (`rationale-only`, modalité `is`, « casserait `aether::sig` »).
- A3 : C-07.1-19 reprend la prémisse « challenge à usage unique » (lines [987, 990]) ; C-07.1-20 la rappelle (« parce que… »).
- A4 : C-09.1-15 réduit à « secret neuf par négociation » ; ajout C-09.1-17 (`requirement`, `must`, ETAT-09, ENR-05) pour « `ml_kem` est le plancher par défaut de toute admission ».
- A5 : C-04.3-23 réduit à la borne `2^20` ; ajouts C-04.3-34 (après chaque fork) et C-04.3-35 (avant toute clé privée ; note de tension avec l'en-tête d'état).
- A6 : C-06.1-21 réduit à la règle ; ajout C-06.1-23 (`security-claim` : un challenge injecté ne sert à rien).
- A7 : C-10-01 réduit à la portée de §10 (`definition`) ; ajout C-10-11 (`prohibition`, `must-not`, PSK statique hors dérivation).
- A8 : repassage de toutes les entrées. Règle au README §1.5. 126 entrées changent de `kind` ou de `modality` ; plus aucun couple `requirement`/`prohibition` en `is` ; toute `prohibition` est en `must-not` ; les « jamais » et négations prescriptives mêlées à une partie positive ont été scindées (ajouts C-01-31, C-03.4-38, C-04.1-39, C-04.3-37, -38, -39, C-04.5-46, C-05.3-17, C-07.2-18, C-07.5-43, -45, -46, C-07.6-22, -23, C-08-32, -33, C-09-06, C-09.1-18, -19, C-09.1-16 pour le temps constant). `ordering` passe en `must` ; C-05.3-07 passe en `is` (revendication de sécurité) ; C-07.5-33 en `must-not`.
- Fusions secondaires : C-04.3-20 scindée (ajout C-04.3-36 : erreur fatale sans sortie) ; C-09.1-11 scindée (recalcul / ajout C-09.1-16 : temps constant).

**Mineurs**
- M1 : ajout C-04.5-45 (« quelques centaines de millisecondes »). M2 : ajout C-04.4-09. M3 : C-06.1-02 reprend « probabiliste et dépendait d'un état volatil ».
- M4, M5 : les comptes ajoutés par l'index (« sept points », « quatre formes ») sont retirés de C-03.4-22 et C-05.2-01.
- M6 : C-06.1-05 mentionne `"type":"challenge"`.
- M7 : C-04.5-26 et C-04.5-30 ne portent plus 150/300 s hors intervalle ; C-07.2-15 passe à [1030, 1032] (borne `[1, 45]` ancrée).
- M8 : C-08-25 reprend le texte du contrat (exception `u16` toujours en note).
- M9 : ajout C-07.5-44 (`ordering`) : ordre complet des vérifications du `release`.
- M10 : contesté, sans modification : les exclusions de §2.2 restent `definition` ; aucun `kind` dédié n'existe dans le schéma imposé et la revue elle-même les juge défendables.

**Obligations** : retrait de CLE-01 sur C-01-02, de ETAT-08 sur C-09.1-03, de FRA-04 sur C-04.5-08 ; ETAT-09 aligné sur C-01-13, -14, -15 ; VIE-08 proposée sur C-01-22 et C-07.6-01.

**Script** : accepte un répertoire ou des fichiers en argument (défaut inchangé) ; erreurs si `requirement`/`prohibition` est en `is` et si `prohibition` n'est pas en `must-not` ; avertissement compté (non bloquant) si aucun mot de 5 lettres ou plus du `summary` n'apparaît dans les `lines` ; le contrôle d'ordre porte sur les débuts de lignes (le fichier est trié par lignes). Test négatif exécuté sur une copie altérée : les deux erreurs sont détectées. L'avertissement restant, C-10.1-01 (« Extraction : `salt = C || T || N_O || N_H` » face à la ligne du bloc), est un faux positif : le résumé nomme l'extraction, la ligne ne contient que la formule. Non appliqué : refus d'un intervalle de plus de 3 lignes hors bloc de code (recommandation de la revue, hors consigne ; les intervalles larges restants sont des blocs de code ou des phrases qui courent sur 3 à 5 lignes). Le script compte 117 lignes.

**Défaut de fond (quote / lines / summary)** : les 8 entrées dont la `quote` a été substituée par la ligne la plus proche et dont l'énoncé court sur plusieurs lignes ont été relues à la main avec leurs voisines ; 45 intervalles ont été resserrés ou élargis pour couvrir l'énoncé complet ; chaque ajout a une `quote` sur la ligne qui porte son énoncé.

**Plages non lues par la revue** (338-387, 413-424, 471-487, 1001-1012, 1038-1052, 1150-1175, 1195-1212, 1238-1287, 1313-1337) : relues contre le contrat ; défauts trouvés et corrigés : « jamais « nettoyé » » (l. 383) isolé en C-01-31 ; clé WireGuard de la requête jamais clé de recherche en 7.6 (l. 1169-1170) isolée en C-07.6-23 ; clôture de la connexion QUIC après commit en 7.6 (l. 1187-1188) isolée en C-07.6-21 ; « interdit/jamais » du JSON signé (l. 1208-1209) isolé en C-08-32. Aucune autre omission trouvée.

**Contestations** : seulement M10 (ci-dessus). Les deux ambiguïtés manquantes (port 8080 ; référence d'horloge) sont les points 31 et 32 du §4. Réserve : la couverture par ligne reste gonflée par les intervalles qui se chevauchent (constat de la revue, non corrigeable sans changer le critère).

**Contre-revue (4107cf27, dernier tour)** : décisions par id, relues contre le contrat.
- N1 (constats, fonctions décrites ou choix de conception, donc `is`) : C-06.2-01 (« il change de statut », l. 941-942) `definition`/`is` ; C-06.2-02 (« détecte… écarte tôt », l. 942-943) `definition`/`is` ; C-07.5-33 `security-claim`/`is` (revendication « ne révèlent jamais », l. 1132) ; C-04.1-37 (« ne passe pas dans cette trame », l. 603) `definition`/`is` ; C-07.5-46 `definition`/`is` ; C-07.1-18 (« ne vérifie pas… C'est délibéré », l. 986) `definition`/`is` avec note : choix de conception déclaré, aucun « doit / ne doit pas ».
- N2 (descriptions sans prescription, donc `is`/`definition`) : C-04.4-05 (« restent régies »), C-09.1-08 (« remplace l'empreinte »), C-09.2-07 et C-09.2-08 (résultats d'étapes, `ordering` reclassés `definition`), C-01-12 (« Orion conserve `classic` »), C-03.2-01 (« est identifié »), C-01-06 (« prépare… puis se tait »). Aucun n'est resté en `must`.
- Cohérence : contrôle ajouté au script (un `security-claim` doit être en `is`) ; aucune autre entrée concernée.
- N3 : C-07.6-06 réduite à la partie négative (aucun renouvellement sans `heliosd_url` valide) ; ajout C-07.6-24 (`requirement`/`must`, « l'échéance mène au chemin de reconnexion existant », note « ajoutée après revue B03 »).
- N4 : C-04.5-30 `lines` [771, 774] (jeton `HANDSHAKE_STALE_AFTER_SECS`) ; C-07.2-18 `lines` [1030, 1032] (`[1, 45]`).
- N5 : phrase sur `should`/`may` harmonisée (§1.5 et §7). Le compte est maintenant de 535 clauses.
