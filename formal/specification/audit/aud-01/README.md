---
task: AUD-01
batch: B03
repo_sha: 3a118b1ee0e4ef9b420b82eb3aeb5f14bb56b09d   # tête de la branche de campagne ; contrat lu à la baseline_revision fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # section Obligations seule (lignes 202-313)
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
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
  Inventaire de la première moitié (§1 à §10) seulement, produit par un seul lecteur et non revu ;
  §11 à §22 relèvent de B04. Le contrôle mécanique garantit l'exactitude des ancres et des citations,
  pas l'exhaustivité ni la fidélité des résumés. Rattachements aux obligations : propositions non validées.
  Reprise possible : relecture par échantillonnage par un relecteur distinct, puis B04.
reviewer: à désigner (relecteur indépendant distinct du producteur ; aucune revue effectuée à ce jour)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-01 / B03 : index des clauses du contrat v5, §1 à §10

Fichiers : `clauses-01-10.yaml` (l'index), `check_index.py` (contrôle), ce `README.md`.
Source : `docs/specification/NEGOCIATION-DE-CLE-V5.md` à la baseline `fced071d` (3145 lignes) ; périmètre lu
intégralement : lignes 338 à 1508 (`## 1.` à la fin de `## 10.`). Toutes les ancres de lignes sont celles de la baseline.

## 1. Mode d'emploi de l'index

1. Chaque entrée de `clauses` est une clause : `id` (`C-<section>-<nn>`, numérotation par sous-section dans l'ordre du texte), `section`, `lines`, `quote`, `kind`, `modality`, `actor`, `summary`, `refs`, `obligations`, `note` (facultatif).
2. Pour retrouver une clause depuis un énoncé : repérer la section (titres `##`/`###`), filtrer `section` dans le YAML, puis lire `summary` ; `lines` donne l'intervalle exact dans le contrat à la baseline (`git show fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md`).
3. `quote` est un extrait verbatim d'une seule ligne comprise dans `lines` : il permet de rechercher la clause par grep dans le contrat. Quand la clause est une ligne de tableau, `quote` est la ligne du tableau.
4. Un intervalle `lines` peut chevaucher celui d'une clause voisine : une phrase portant plusieurs exigences indépendantes a été scindée en plusieurs clauses qui partagent des lignes (et parfois la même `quote`).
5. `modality: is` désigne un énoncé descriptif à valeur contractuelle (indicatif du contrat sans « doit ») ; `must`/`must-not` ne sont utilisés que lorsque le contrat emploie une forme impérative ou un « jamais » / « seulement » exprimant une contrainte. Aucune modalité n'a été renforcée : en cas de doute c'est `is`.
6. `refs` ne contient que les renvois `§N` littéralement présents dans les lignes de la clause (calculés mécaniquement).
7. `obligations` est une PROPOSITION de rattachement au catalogue (section `## Obligations` de `VERIFICATION-FORMELLE-NEGOCIATION-V5.md`) ; elle n'est ni validée ni exhaustive ; les identifiants `HYP-*` et `MEN-*` n'ont pas été rattachés.
8. `note` consigne des faits (ambiguïté, quantificateur implicite, terme non défini, tension apparente, valeur répétée) sans arbitrage ; les points transversaux sont numérotés au §4 ci-dessous.
9. Les lignes de tableau de moins de 30 caractères (17 cas, voir la sortie du script) ont pour `quote` la ligne entière : aucune citation de 30 caractères n'existe sur une seule ligne ; le script les accepte uniquement quand la ligne entière est plus courte que 30 caractères. Le tableau 3.1 (7 lignes courtes) forme une seule clause.
10. Contrôle : `python3 formal/specification/audit/aud-01/check_index.py` depuis la racine du dépôt (schéma, ids, ordre, bornes, citation littérale à la baseline, section, statistiques, couverture). Le YAML a été produit par un générateur local non versionné ; seul le YAML fait foi.

## 2. Statistiques (sortie du script, telle quelle)

```text
clauses: 502
by section: 1=30, 2.1=8, 2.2=8, 3.1=1, 3.2=4, 3.3=9, 3.4=37, 4.1=38, 4.2=17, 4.3=33, 4.4=8, 4.5=43, 5.1=4, 5.2=8, 5.3=16, 6.1=22, 6.2=4, 7.1=24, 7.2=17, 7.3=2, 7.4=3, 7.5=42, 7.6=20, 8=31, 8.1=3, 8.2=3, 8.3=2, 8.4=7, 9=5, 9.1=15, 9.2=10, 10=10, 10.1=4, 10.2=14
by kind: assumption=2, definition=53, error=23, format=84, ordering=15, parameter=90, prohibition=25, rationale-only=15, requirement=161, security-claim=32, state=2
quotes under 30 chars (entire short line): 17
scope lines 338-1508: non-blank covered 847/948 = 89.3%
uncovered ranges over 25 lines: none
errors: 0
```

## 3. Lignes sans clause et justification

Aucune plage de plus de 25 lignes consécutives n'est non couverte. Les lignes non vides non couvertes (101 sur 948) sont toutes sans contenu normatif propre :

- titres de section et de sous-section (`##`, `###`, `####`) : 338, 408, 410, 425, 444, 446, 458, 470, 489, 542, 544, 606, 631, 706, 733, 804, 806, 821, 845, 882, 884, 906 (« Règles normatives : » est une amorce), 939, 949, 951, 1002, 1037, 1053, 1067, 1150, 1195, 1253, 1274, 1300, 1319, 1351, 1364, 1369, 1384, 1421, 1437, 1455, 1466 ;
- en-têtes et séparateurs de tableaux : 343-344, 353-354, 448-449, 495-496, 546-547, 592-593, 608-609, 735-736, 854-855, 963-964, 997-998, 1014-1015, 1134-1135, 1197-1198, 1215-1216, 1489-1490 ;
- balises de blocs de code (` ``` `) : 679, 687, 813, 825, 827, 829, 831, 833, 835, 837, 839, 895, 904, 1078, 1081, 1102, 1240, 1395, 1406, 1457, 1460, 1468, 1479 ;
- amorces de listes sans énoncé propre : 412 (« Le protocole fournit : »), 427 (« Le protocole ne fournit pas : »), 1444 (« Soit : »).

Les blocs de code et exemples sont couverts par une clause de format (JSON des enveloppes 5.2, structure des messages, octets signés 8.1 à 8.4, engagement 9.1, `salt`/`info` 10.1-10.2) ; aucun exemple n'a été écarté. Aucune plage n'a été jugée « justification pure » : les paragraphes de justification qui énoncent une contrainte ou une revendication ont été relevés (`kind: rationale-only`, 15 clauses).

## 4. Ambiguïtés, valeurs divergentes et tensions repérées (sans arbitrage)

Matière pour AUD-04/05. Les ids renvoient à `clauses-01-10.yaml`.

1. `confirmation_timeout_secs` : la table 7.2 dit « strictement positif » (C-07.2-10, l. 1024) alors qu'Orion n'accepte que `[1, 45]` s (C-07.2-14, l. 1030 ; C-04.5-12, l. 748 : « 45 secondes, refusé hors borne »). Le tableau 4.5 n'indique pas la borne basse. Le contrat de signature 8.3 (C-08.3-01) porte la valeur en `u32`.
2. Représentations filaires : 4.1 (C-04.1-22, l. 577-583) impose base64 / hexadécimal canoniques et refuse toute autre représentation ; 5.1 (C-05.1-03, l. 817-818) dit que `[u8; 16]`, `[u8; 32]` et `Vec<u8>` sont des tableaux d'entiers JSON (C-05.1-04 : clés et signatures en chaînes base64). La canonicité des tableaux d'entiers n'est pas énoncée.
3. Code d'erreur d'une représentation non canonique : 4.2 (C-04.2-16, l. 626-628) dit « refus `rejected` » pour une entrée cryptographique non canonique ; 5.3 (C-05.3-03, l. 856) réserve `protocol` aux « trame, encodage ou version invalides » avant authentification ; 4.1 (C-04.1-26) refuse « toute représentation différente » sans nommer de code.
4. Moment et code des « erreurs de protocole » après mTLS : un second flux (C-04.1-18, l. 567) et un second `challenge_request` (C-06.1-09, l. 912-914) ferment la connexion sans que le code public soit nommé ; `protocol` est défini « avant toute authentification » (C-05.3-03) alors que ces cas surviennent après le mTLS et avant l'authentification applicative.
5. Périmètre de `rejected` : « tout refus avant installation du slot » (C-05.3-04, l. 857) face à `internal` « après authentification, à l'installation du slot ou après » (l. 858) ; la liste de causes de `rejected` (C-05.3-06, l. 860-863) n'inclut pas les dépassements de budget de débit ni les refus de 4.5. Les dépassements de limites (C-04.5-05, -06, -07) n'ont pas de code nommé.
6. Indistinguabilité de `rejected` : revendiquée « par le code ou la forme de la réponse » (C-05.3-07, l. 863-864) mais l'uniformité « ne prétend pas rendre les coûts strictement constants » (C-05.3-11, l. 873-874) ; la portée (observables couvertes) n'est pas définie.
7. Statuts HTTP du `release` : 7.5 affirme qu'ils « ne révèlent jamais l'état du slot » (C-07.5-33, l. 1132) mais distingue `401` (source non résolue), `403` (identité/certificat/signature) et `500` (échec d'écriture ou de transition) (C-07.5-36, -37, -40, l. 1138-1142).
8. Aléa, contraintes de reseed : 4.3 exige un reseed `<= 2^20` générations, après chaque fork et avant toute clé privée, et `prediction_resistance = true` pour une clé privée (C-04.3-23, -24, l. 682-686) ; l'état en tête du document (l. 71-98, hors périmètre B03) déclare que le reseed avant chaque clé privée et la résistance à la prédiction par appel « restent une limite connue » et cite un reseed toutes les 4096 générations.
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

Total : 30 points.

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
- Les rattachements `obligations` sont des propositions ; les obligations `HYP-*` et `MEN-*` du catalogue n'ont pas été rapprochées ; `VIE-08` et `ENR-04` n'apparaissent dans aucune clause de §1-§10.
- Aucune revue indépendante ; les résumés n'ont été relus que par le producteur (contrôle mécanique des citations et des ancres seulement).
- Les modalités `should` et `may` sont peu utilisées : le contrat emploie surtout l'indicatif ; les « peut » du contrat (par exemple l. 376, 655) sont codés `may`.
- Les clauses de forme (`format`) des structures binaires résument les champs ; l'ordre exact des octets signés est celui du bloc cité (lignes `lines`), non recopié intégralement dans `quote`.
