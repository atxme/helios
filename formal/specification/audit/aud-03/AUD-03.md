---
task: AUD-03
batch: B05
repo_sha: 2450058b0cfb79337f8253669b573564ee9fb31b   # tête de campagne ; worktree formal-v5/aud-03, arbre propre au départ ; sources normatives inchangées depuis fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # lu en entier (376 lignes)
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lu aux lignes citées et en entier pour §2 à §17 ; 3145 lignes
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: formal/specification/NORMATIVE-COVERAGE.md
    git_blob_or_sha256: 45c5a24121a66180fd02123eb6d81801ff5cc9b2
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/clauses-16-22.yaml
    git_blob_or_sha256: 49c9f68efcc2879e4a5db47df6b7d95732f0a744
  - path: formal/specification/audit/aud-01/clauses-00.yaml
    git_blob_or_sha256: 73b26661bf8297c678d7857e30501ccb662ad108
  - path: formal/specification/audit/aud-01/README.md   # §0, §1
    git_blob_or_sha256: 005867d9eef00f448f9930106291fb420f7d7bec
  - path: formal/specification/audit/aud-01/README-16-22.md   # §4, §5, §8
    git_blob_or_sha256: a101c852117d8b979a7ee60fe3f9ac040009552d
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf
  - path: formal/governance/gov-review/ARBITRAGE-B01.md   # DEC-11, N3, N7, N9
    git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-03/check_coverage.py
bounds: n/a (lecture manuelle ; aucun outil de preuve, aucun build ; auto-contrôle : graine 7041, 12 obligations fidèles tirées ; toutes les entrées plus faible, plus forte, écart, à retirer rouvertes)
verdict: ouverte
limits: >-
  Première lecture par le producteur, aucune revue indépendante à ce jour. Le contrôle mécanique garantit identifiants, énumérations, bornes de lignes et cohérence interne, pas la justesse des comparaisons.
  Les 741 exigences du corps (index §1 à §15, §16, §18, §19) n'ont pas été relues une à une contre le contrat : la partie « non couverte » procède des résumés de l'index et des énoncés des obligations ; les clauses rattachées par l'index à une obligation sont tenues pour couvertes quand l'énoncé de l'obligation les porte, sans autre preuve.
  ROTATION-CERTIFICATS.md, ADR, TESTING.md, le Rust et les modèles formels ne sont pas lus ; aucune obligation n'est instruite. Les HYP et MEN ne sont pas rapprochées clause par clause.
reviewer: relecteur indépendant, distinct du producteur Claude Sonnet 5.5 (à désigner)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-03 / B05 : matrice clause-obligation vérifiée, §17 du contrat v5

Fichiers : `coverage.yaml` (matrice : 56 revendications, 51 obligations, exigences non couvertes), `check_coverage.py` (contrôle), ce fichier. **Un décompte de couverture n'est pas une couverture de preuve** (arbitrage B01, N9) : « complète » dit seulement que l'énoncé d'au moins une obligation porte la revendication ; aucune obligation n'a été instruite ni prouvée. Les comparaisons sont faites texte contre texte, après réouverture du contrat aux lignes citées (baseline `fced071d`, 3145 lignes) ; le champ `obligations` de l'index AUD-01 est une proposition, ici contrôlée.

## 1. Synthèse chiffrée

| Mesure | Valeur |
| --- | --- |
| Lignes du §17.1 (32) | complète 21, partielle 11, aucune 0 |
| §17.2 (10 énoncés) | complète 3, partielle 5, hors vérification formelle 2 ; §17.3 (13) : 10 non-revendications (hors vérification formelle), 2 énoncés positifs complets (-08, -12), 1 partiel (-13) |
| Obligations (51) | fidèle 17, à préciser 28, écart 6 |
| Champs de comparaison non identiques (204 champs) | plus faible 16, plus forte 7, non comparable 23, contrat muet 7 |
| Candidats initiaux (NORMATIVE-COVERAGE.md, 65 attaches) | confirmés 59 (plusieurs en soutien partiel), à retirer 2 (ETAT-03 ligne 2657, OBS-02 ligne 2680), à compléter 4 ; ajoutés : 9 attaches sur le §17.1 |
| Exigences du corps hors rattachement (120 clauses examinées) | à instruire 45, exploitation/test 52, hors périmètre 13, détail d'encodage 10 |
| Écarts numérotés | K-01 à K-19 |

## 2. Tableau §17.1 : revendication, obligations retenues, couverture, résidu

Rôle : P principal, p partiel, s support ; `+` = ajoutée par ce lot ; `-` = candidat à retirer.

| Clause (l.) | Revendication | Obligations retenues | Couverture | Résidu |
| --- | --- | --- | --- | --- |
| 17.1-01 (2657) | protection du premier handshake | CLE-02(P) ETAT-02(p) ETAT-03(-) | partielle | mode `static_psk` (aucune protection post-quantique du PSK statique) ; ordre cô… |
| 17.1-02 (2658) | Substitution de `kem_public_key` | AUT-01(P) FIL-02(p) | complète | none |
| 17.1-03 (2659) | Substitution du ciphertext | AUT-01(P) FIL-02(p) | complète | none |
| 17.1-04 (2660) | Confusion de pair | AUT-01(P) CLE-01(P) IDE-02(p) CLE-03(s)+ | complète | none |
| 17.1-05 (2661) | Rejeu d'une requête authentifiée | FRA-02(P) FRA-01(p) AUT-01(s)+ | complète | none |
| 17.1-06 (2662) | Rejeu vers une autre gateway | AUT-01(P) FRA-02(p) IDE-03(p)+ | partielle | ordre « vérifiée avant toute pose » : aucune obligation ne l'énonce (C-13-38 co… |
| 17.1-07 (2663) | Réponse d'une autre transaction | FRA-03(P) AUT-01(p) | complète | none |
| 17.1-08 (2664) | Changement de mode | AUT-01(P) FIL-03(p) ETAT-09(p) | complète | none |
| 17.1-09 (2665) | Modification de l'horodatage | FRA-04(P) AUT-01(p) CLE-01(s)+ | partielle | aucune obligation n'énonce que la signature de la requête couvre `timestamp_uni… |
| 17.1-10 (2666) | Corrélation de deux sessions `static_psk` | CLE-03(P) | partielle | énoncé de non-liaison par un observateur (avec ou sans transcript déchiffré) ;… |
| 17.1-11 (2667) | Recherche exhaustive sur un PSK statique | CLE-03(p) CLE-04(p) CLE-06(p) | partielle | le code ne contrôle que la longueur (C-09.1-05/-06) ; un secret possédé hors ba… |
| 17.1-12 (2668) | Énumération des pairs par les erreurs | OBS-01(P) IDE-02(p) OBS-02(p)+ VIE-01(s)+ | partielle | journal protégé : aucune obligation (exigence d'exploitation C-05.3-09) ; obser… |
| 17.1-13 (2669) | Immobilisation par délai signé | FIL-03(P) OBS-03(s) | complète | none |
| 17.1-14 (2670) | Source UDP falsifiée | OBS-03(P) | complète | none |
| 17.1-15 (2671) | Abus CPU par source réelle | OBS-03(P) OBS-04(s) | partielle | granularité de comptage par adresse (IPv4, `/64`) ; durée et nature (glissante… |
| 17.1-16 (2672) | Rétention des permis QUIC | OBS-03(P) FRA-01(p)+ VIE-05(p) | complète | none |
| 17.1-17 (2673) | Concurrence par pair | ETAT-01(P) ETAT-07(p) | complète | none |
| 17.1-18 (2674) | PSK annoncé avant pose | ETAT-02(P) | complète | none |
| 17.1-19 (2675) | Confirmation sans clé WireGuard | ETAT-03(P) AUT-03(p) | complète | none |
| 17.1-20 (2676) | État incohérent après commit | ETAT-06(P) ETAT-05(p) | partielle | quantificateur universel sur tout échec postérieur à la signature (persistance… |
| 17.1-21 (2677) | Vieillissement d'un PSK | VIE-03(P) VIE-02(p) FIL-03(s)+ | complète | none |
| 17.1-22 (2678) | Slot conservé pour un pair disparu | VIE-06(P) VIE-05(p) | partielle | retrait effectif à 300 s (sûreté et vivacité) ; pose du keep-alive et refus d'a… |
| 17.1-23 (2679) | Tunnel mort après redémarrage gateway | VIE-07(P) ETAT-08(p) | partielle | déclencheur 150 s, condition de reçu `ml_kem`, exclusion de `static_psk`, borne… |
| 17.1-24 (2680) | Retrait demandé par un autre pair | VIE-04(P) IDE-04(s)+ OBS-02(-) | complète | none |
| 17.1-25 (2681) | Ancien retrait rejoué contre un nouveau tunnel | VIE-04(P) ETAT-01(p) | complète | none |
| 17.1-26 (2682) | Fuite après échec Orion | VIE-09(P) | complète | none |
| 17.1-27 (2683) | Downgrade réseau | ETAT-09(P) ETAT-04(p) ETAT-08(p) | complète | none |
| 17.1-28 (2684) | Vol du fichier d'identité Windows | OBS-05(p) | partielle | mécanisme DPAPI et liaison au compte : essai sur cible (C-20.2-35) ; poste comp… |
| 17.1-29 (2685) | Fuite de clé privée à l'enrôlement | ENR-07(P) CLE-05(p) | complète | none |
| 17.1-30 (2686) | Demande d'enrôlement non autorisée ou rejouée | ENR-02(P) ENR-04(P) ENR-05(p) | complète | none |
| 17.1-31 (2687) | Absence de possession WireGuard | ENR-03(P) | complète | none |
| 17.1-32 (2688) | Substitution du document d'enrôlement | ENR-06(P) ENR-01(P) FIL-02(s) | complète | none |

§17.2 (C-17.2-01 à -10) : `-01` partielle (AUT-01 omet l'horodatage, K-02) ; `-02`, `-07`, `-09` complètes (FRA-04, FRA-02) ; `-03`, `-04`, `-06`, `-10` partielles (lien à la dérivation, absence d'horodatage du `release`, ordre « avant toute cryptographie », « impossible » : probabilité de collision) ; `-05` et `-08` hors vérification formelle (présentation ; message d'exploitation). C-17.1-33 : historique v4.

## 3. Tableau §17.3 : non-revendications et risque de sur-revendication

| Clause | Énoncé | Obligations liées | Risque de sur-revendication |
| --- | --- | --- | --- |
| 17.3-01 | ne prétend pas empêcher un déni de service par botnet ou satu… | OBS-03 OBS-04 | none : OBS-03/OBS-04 parlent de bornes d'admission, pas de résistance au DoS ; MEN-23 sépare « saturation hors contrat » |
| 17.3-02 | ne prétend pas détecter immédiatement la disparition d'un cli… | VIE-06 | none : VIE-06 ne revendique aucun délai de détection ; MEN-19 le sépare |
| 17.3-03 | ne prétend pas détecter la disparition d'un client si le pair… | VIE-06 | none : VIE-06 cite la dépendance ; en revanche le contrat pose le keep-alive côté gateway (C-12.1-15) et aucune obligation ne le couvre |
| 17.3-04 | ne prétend pas garantir que les deux bouts s'accordent sur le… | ETAT-06 VIE-07 | faible : AUT-02 et FRA-03 portent la nature « Accord » ; une propriété « commit signé implique Orion Up » contredirait la non-revendication ; MEN-25… |
| 17.3-05 | ne prétend pas empêcher la perte du commit : elle est tolérée. | ETAT-06 VIE-07 | faible : même risque que C-17.3-04 pour AUT-03 (« déclare la négociation terminée après vérification du commit ») |
| 17.3-06 | ne prétend pas renouveler un PSK sans interrompre brièvement… | VIE-09 VIE-03 | none : VIE-09 renvoie la coupure à l'essai ; C-21-29 interdit de citer un chiffre |
| 17.3-07 | ne prétend pas révoquer par CRL ni OCSP. | ETAT-07 ENR-05 | moyen : le catalogue parle de « révocation » d'identités et de CA (l. 32, 101 ; MEN-07, Q-07, IDE-03 « retrait des identités ») sans préciser que le… |
| 17.3-08 | Retirer un accès se fait par `helios peer remove` (énoncé pos… | ETAT-07 | none |
| 17.3-09 | ne prétend pas protéger un poste compromis sous le compte de… | OBS-05 CLE-05 | faible : CLE-05 et OBS-05 sont bornées par HYP-11 et MEN-24 (garanties perdues avec l'accès au processus) |
| 17.3-10 | ne prétend pas tunneller le DNS du client. | - | none : aucune obligation ni hypothèse ne touche le DNS |
| 17.3-11 | ne prétend pas rendre tous les chemins de rejet strictement c… | OBS-01 CLE-03 | faible : la nature Équivalence de OBS-01 et CLE-03 pourrait être lue comme une équivalence de traces ; MEN-22 la limite explicitement (« un code unif… |
| 17.3-12 | Le protocole empêche l'identité admise de choisir un autre pa… | IDE-02 OBS-01 | none |
| 17.3-13 | Le protocole borne le nombre de mesures possibles (revendicat… | OBS-03 OBS-01 | none |

## 4. Les 51 obligations : verdict et nature de l'écart

Champs : Q quantificateur, P population, E exceptions, H hypothèses ; − plus faible, + plus forte, ? non comparable, ∅ contrat muet.

| Obligation | Verdict | Q P E H | Nature | K |
| --- | --- | --- | --- | --- |
| AUT-01 | écart | − = = = | La liste des éléments engagés par la requête (cat. l. 257) omet `client_nonce` et `timestamp_unix`, signés pa… | K-02 |
| AUT-02 | à préciser | = + = = | « Relier aux messages précédents » (cat. l. 258) est plus fort que la liaison portée par les octets signés (c… | K-09 |
| AUT-03 | fidèle | = = = = | aucun écart relevé | - |
| CLE-01 | fidèle | = = = = | aucun écart relevé | - |
| CLE-02 | à préciser | = ? = = | Le contrat revendique la protection du premier handshake sans condition de mode (l. 414-415, 2657) ; l'obliga… | K-07 |
| CLE-03 | à préciser | ? ? = = | La revendication du contrat « ne peut plus relier deux transactions » (l. 1412-1413) n'est qu'« évaluée » par… | K-16 |
| CLE-04 | à préciser | = = = ∅ | La « faible probabilité de collision » (cat. l. 272) n'a pas de pendant normatif dans le contrat ; la couvert… | K-16 |
| CLE-05 | à préciser | = − = = | Le PSK statique « ne circule jamais dans le protocole » (contrat l. 1366-1367) et les règles 1 et 3 de §16 (l… | K-16 |
| CLE-06 | à préciser | = = ? = | Le corps exige reseed avant toute clé privée et résistance à la prédiction (l. 683-686) alors que le préambul… | K-16 |
| ENR-01 | fidèle | = = = = | aucun écart relevé | - |
| ENR-02 | à préciser | = − ? = | La liste des champs liés (l. 238) est plus étroite que les octets signés de l'invitation (contrat l. 2534-254… | K-13 |
| ENR-03 | à préciser | = ? = = | Le refus d'un résultat X25519 nul n'a pas d'acteur dans le catalogue ; le contrat l'attribue à Orion (l. 2495… | K-14 |
| ENR-04 | à préciser | = = = ? | « Atomique et durable » (l. 240) précise le contrat : celui-ci écrit « synchronise » (l. 2507) sans sémantiqu… | K-13 |
| ENR-05 | à préciser | = ? ? = | « Clé révoquée » (cat. l. 241) et « admission conforme » ne sont pas les termes du contrat (« retirée par `pe… | K-13 |
| ENR-06 | à préciser | = = ? = | Le traitement d'une transition de rotation entre l'invitation et le document est contradictoire (contrat l. 2… | K-14 |
| ENR-07 | fidèle | = = = = | aucun écart relevé | - |
| ENR-08 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-01 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-02 | à préciser | = = ? ? | « Pose réelle » (cat. l. 281) et « acquittement » (contrat l. 2294) ne sont pas équivalents sans le contrat d… | K-18 |
| ETAT-03 | écart | + ? = + | Le catalogue énonce « handshake avec le candidat de la transaction courante » (l. 282) là où le contrat exige… | K-05 |
| ETAT-04 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-05 | écart | − = + = | La cause exclusive (« si, et seulement si », contrat l. 1636-1637) n'est pas dite, et la « responsabilité de… | K-04 |
| ETAT-06 | écart | − = = ∅ | Le quantificateur du contrat (aucun rollback après l'émission du commit, tout échec postérieur à la signature… | K-03 |
| ETAT-07 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-08 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-09 | à préciser | = − ? = | Les trois cas de downgrade côté Orion (contrat l. 2367-2370) sont subsumés sans être nommés ; le plancher d'u… | K-18 |
| FIL-01 | fidèle | = = = = | aucun écart relevé | - |
| FIL-02 | fidèle | = = = = | aucun écart relevé | - |
| FIL-03 | fidèle | = = = = | aucun écart relevé | - |
| FRA-01 | fidèle | = = = = | aucun écart relevé | - |
| FRA-02 | fidèle | = = = = | aucun écart relevé | - |
| FRA-03 | à préciser | = = ∅ = | Pour le commit reçu par Orion, le contrat ne dit pas que `transaction_id` et challenge sont comparés (l. 1064… | K-10 |
| FRA-04 | à préciser | = = − ? | L'ordre « avant toute vérification cryptographique » et le lien de l'horodatage à la dérivation (contrat l. 2… | K-18 |
| IDE-01 | écart | − = = = | L'obligation (cat. l. 250) exige moins que le contrat (l. 563) : le contrat interdit la reprise TLS et le 0-R… | K-01 |
| IDE-02 | à préciser | = − = = | L'unicité des empreintes n'est pas dite « génération active et suivante comprises » (contrat l. 481) ; MEN-27… | K-15 |
| IDE-03 | à préciser | = ? ? = | L'appariement TLS/PQ « même génération » (cat. l. 252) n'est pas énoncé par le contrat (l. 479-481) ; chevauc… | K-15 |
| IDE-04 | à préciser | = = = ? | La « fenêtre de validité » (cat. l. 253) ne reprend ni la borne de 825 jours ni `not_before <= not_after` (co… | K-15 |
| OBS-01 | à préciser | = − = = | L'énoncé ne distingue pas les observateurs (contrat l. 866-867 : `internal` n'est observable que par un pair… | K-18 |
| OBS-02 | à préciser | − = = ? | La revendication « les statuts ne révèlent jamais l'état du slot » (contrat l. 1132) n'est pas énoncée ; 500… | K-11 |
| OBS-03 | à préciser | = − − = | La clé de comptage par adresse (IPv4 ou préfixe IPv6 `/64`, contrat l. 741) et les trois événements de libéra… | K-12 |
| OBS-04 | fidèle | = = = = | aucun écart relevé | - |
| OBS-05 | à préciser | ? ? = = | La revendication « DPAPI lié au compte » (contrat l. 2684) n'est pas nommée et le corps n'en décrit pas le mé… | K-19 |
| VIE-01 | fidèle | = = = = | aucun écart relevé | - |
| VIE-02 | fidèle | = = = = | aucun écart relevé | - |
| VIE-03 | à préciser | = = = ∅ | « Au premier seuil » (cat. l. 296) ne dit pas que le seuil d'Orion est 80 % tandis que la gateway retire à 10… | K-17 |
| VIE-04 | à préciser | = − = = | La comparaison de la clé gateway du corps à l'identité locale (contrat l. 1109) et l'ordre des vérifications… | K-17 |
| VIE-05 | à préciser | − = = = | La liste des causes de retrait du PSK `ml_kem` est exclusive dans le contrat (l. 1819-1820 « et seulement ceu… | K-08 |
| VIE-06 | à préciser | − = = ∅ | Le retrait à 300 s d'âge de handshake (contrat l. 2063-2065) n'est pas énoncé comme tel et la pose du keep-al… | K-08 |
| VIE-07 | à préciser | = = ? = | La borne des tentatives n'est pas fixée (contrat l. 1660, 1929-1931, 2155-2161 divergents, Q-02) ; le déclenc… | K-08 |
| VIE-08 | à préciser | = ? ∅ ∅ | L'obligation ajoute une condition de progression (backend, nettoyage) absente du contrat et un critère d'atte… | K-17 |
| VIE-09 | écart | + + + = | L'obligation (cat. l. 302) couvre tout échec de négociation côté Orion ; le contrat ne conserve l'adaptateur… | K-06 |

## 5. Écarts

Chaque écart cite le catalogue (« cat. ») et le contrat aux lignes de la baseline ; ils n'arbitrent rien et ne proposent aucune réécriture. Le détail champ par champ est dans `coverage.yaml` (`obligations[].comparison`).

- **K-01 · IDE-01, obligation plus faible.** Cat. l. 250 « Ni reprise ni 0-RTT ne réintroduisent une identité ancienne » ; contrat l. 563 « La reprise TLS et le 0-RTT sont interdits » (l. 551 « désactivées »). Un modèle admettant la reprise sans identité héritée satisfait IDE-01 sans satisfaire §4.1.
- **K-02 · AUT-01, plus faible.** Cat. l. 257 énumère transaction, challenge, mode, matériel de clé, deux identités, gateway, certificats ; contrat l. 1286-1287 signe aussi `client_nonce` et `timestamp_unix`. La ligne §17.1 « modification de l'horodatage » (l. 2665) et C-17.2-01 n'ont pas d'énoncé de couverture par la signature (FRA-04 dit seulement « signés »).
- **K-03 · ETAT-06, plus faible.** Cat. l. 285 : perte du commit, erreur d'envoi, fermeture QUIC ; contrat l. 1516-1517 « aucun rollback après l'émission du commit », l. 1616-1617 « un échec après la signature ... ne retombe jamais sur le slot ». Un modèle qui ne génère que ces trois événements ne couvre pas « tout échec postérieur » ; ligne 2676 partielle.
- **K-04 · ETAT-05, plus faible et plus forte.** Cat. l. 284 « échec, timeout et annulation restaurent » ; contrat l. 1636-1637 « si, et seulement si » huit causes. Inversement « garde une responsabilité de nettoyage » (cat. l. 284) n'a pas de clause de corps : aucune occurrence de « nettoyage » ; la garde de destruction n'existe qu'au préambule (l. 31-34, C-P-12, statut non tranché) ; côté Orion l. 1997-1999 seulement.
- **K-05 · ETAT-03, plus forte ; mode non distingué.** Cat. l. 282 « handshake ... avec le candidat de la transaction courante » ; contrat l. 1590-1592, 1604 : séquence strictement supérieure à celle mémorisée avant la pose, et l. 1608-1609 en infère l'usage du candidat (cat. l. 195-198 garde cela comme résultat recherché). En `static_psk` le candidat est le PSK configuré (l. 1415, 1596-1597) : l'appartenance à la transaction ne se déduit pas du PSK. Un contre-exemple sous le contrat de backend le plus permissif (DEC-11) ne contredit pas le mécanisme du contrat.
- **K-06 · VIE-09, plus forte.** Cat. l. 302 « Un échec de négociation côté Orion conserve la protection de routage » ; contrat l. 1655-1658 limite le cas à un échec après la pose locale ; à la déconnexion l'adaptateur est démonté (l. 1075-1076, 1831-1833) ; état après trois échecs muet (l. 1663-1664).
- **K-07 · CLE-02 et lignes 2657-2660, mode non distingué (N7).** Contrat l. 414-415 et 2657 sans condition de mode ; CLE-02 limité à `ml_kem`. Les lignes 2658-2660 (clé KEM, ciphertext, « dans le HKDF ») ne valent qu'en `ml_kem` (l. 1437-1440) sans le dire. En `static_psk` la ligne 2657 n'a aucun énoncé ; la correspondance est non comparable (README-16-22 §4 pt 11).
- **K-08 · VIE-05, VIE-06, VIE-07, plus faibles ou non comparables.** VIE-05 « le retrait reste possible » (cat. l. 298) contre l. 1819-1820 « et seulement ceux-là » ; VIE-06 n'énonce ni le retrait à 300 s (l. 2063-2065) ni la pose du keep-alive par la gateway (l. 1778-1779, 1798-1802) ; VIE-07 : bornes de tentatives incompatibles (l. 1660, 1929-1931, 2155-2161 ; Q-02) et déclencheur à 150 s absent (l. 2144-2147). Lignes 2678 et 2679 partielles.
- **K-09 · AUT-02, plus forte.** Cat. l. 258 « Relier ... aux messages précédents » ; contrat l. 1321-1333 : confirmation et commit ne signent que version, challenge, `transaction_id`. Un contre-exemple d'accord sur le mode ou les clés serait un faux positif relatif au contrat.
- **K-10 · FRA-03 et ETAT-06, contrat muet.** La comparaison de `transaction_id` et du challenge du commit par Orion n'est pas écrite (contrat l. 1064-1065, 2337) ; l'obligation la suppose (cat. l. 267, 285) ; ligne 2663 « des deux côtés ».
- **K-11 · OBS-02 (corrigé à l'auto-contrôle).** Contrat l. 1132 « ne révèlent jamais l'état du slot » non repris par cat. l. 309 ; le statut 500 (l. 1142) peut se distinguer de 204 pour le pair authentifié (README.md §4 pt 7).
- **K-12 · OBS-03, plus faible.** Cat. l. 310 « budgets par source » contre l. 741 « IPv4 ou préfixe IPv6 `/64` » ; libération du permis au premier de quatre événements (l. 782-784) réduite à l'échéance absolue. Ligne 2671 partielle.
- **K-13 · ENR-02, ENR-04, ENR-05.** Liste des champs liés plus étroite que les octets signés (cat. l. 238 ; contrat l. 2534-2547) ; tolérance d'horloge de 300 s du préambule (l. 138-139) de statut non tranché ; « atomique et durable » (cat. l. 240) contre « synchronise » (l. 2507) ; « clé révoquée » et « admission conforme » (cat. l. 241) contre « retirée par `peer remove` » (l. 2509) et `static_psk` (l. 2805-2807 contre l. 2381).
- **K-14 · ENR-03, ENR-06, contrat ambigu.** Acteur du refus du secret X25519 nul (l. 2495-2498 ; pt 41) ; transition de rotation entre invitation et document, acceptée l. 2592-2594, refusée par le préambule l. 153-154 (pt 58) ; brouillon affiché sans vérification (l. 2526-2528) contre signature vérifiée « avant d'afficher » (l. 2587).
- **K-15 · IDE-02, IDE-03, IDE-04.** Unicité « génération active et suivante comprises » (l. 481) absente ; appariement TLS/PQ de même génération non écrit (l. 479-481) ; 825 jours et `not_before <= not_after` (l. 528-529) non repris ; MEN-27 (cat. l. 145) cite IDE-02 pour la résolution VIP vers un pair, absente de son énoncé.
- **K-16 · CLE-03 à CLE-06.** CLE-03 « évaluer » contre « ne peut plus relier deux transactions » (l. 1412-1413) ; CLE-04 « faible probabilité de collision » sans pendant (contrat muet) ; CLE-05 omet « le secret PSK statique ne circule jamais dans le protocole » (l. 1366-1367) et les règles 1 et 3 de §16 (l. 2640-2649) ; CLE-06 : corps l. 683-686 contre limite connue du préambule l. 93-98.
- **K-17 · VIE-03, VIE-04, VIE-08.** VIE-03 « premier seuil » : Orion 80 %, gateway 100 % (l. 1879-1881) et autres déclencheurs d'Orion (l. 1909-1925) ; VIE-04 omet la comparaison de la clé gateway (l. 1109) et l'ordre des vérifications ; VIE-08 ajoute des conditions (backend répond, nettoyage progresse) et un critère d'atteignabilité sans clause (C-12.2-30 à -32 seules).
- **K-18 · ETAT-02, ETAT-09, FRA-04, OBS-01.** ETAT-02 « pose réelle » contre « acquittement » (l. 2294) ; ETAT-09 ne nomme pas les trois cas de downgrade d'Orion (l. 2367-2370) ni le plancher d'un pair `static_psk` (l. 2381 contre l. 2805-2807) ; FRA-04 omet l'ordre « avant toute vérification cryptographique » et le lien à la dérivation (l. 2694-2702) ; OBS-01 ne distingue pas les observateurs (l. 866-867).
- **K-19 · Revendications sans énoncé et candidats à retirer.** OBS-05 ne nomme ni DPAPI ni le vol de fichier (ligne 2684) ; C-17.2-04 et C-17.2-08 sans obligation propre ; candidats initiaux à retirer : ETAT-03 pour la ligne 2657 (relation indirecte avec la confidentialité du premier handshake) et OBS-02 pour la ligne 2680 (uniformité des réponses, non autorisation).

## 6. Exigences du corps à instruire

45 clauses `non couverte : à instruire` (détail et motifs des 120 clauses examinées : `coverage.yaml`, `uncovered_requirements`). Les huit plus importantes :

1. **Keep-alive posé par la gateway** : C-12.1-25, -27, -28, -29, C-12.4-16, -18 (refus à l'admission, au chargement et à la relecture ; démarrage en échec). Prémisse de la ligne 2678 et de C-17.3-03.
2. **Socket de négociation hors tunnel, préparé avant la montée de l'interface** : C-13-07, C-13-08 (ordre côté Orion de « ML-KEM avant WireGuard », ligne 2657).
3. **Causes exclusives de retrait du PSK `ml_kem`** : C-12.2-11 (« et seulement ceux-là »).
4. **Drapeau `preshared_key_is_negotiated`** : C-13-82, C-13-84 (distinction PSK négocié et statique, utile à N3).
5. **`release` : clé gateway et ordre des contrôles** : C-07.5-17, -14, -44 ; pas de DNS ni de repli sur le port public : C-07.5-08, -09.
6. **Déclencheurs de renégociation d'Orion** : C-12.3-29 à -32 (reconnexion, réseau, rotation, incident), C-12.4-22 (150 s, état connecté).
7. **Signature du brouillon `.orion` côté émission** : C-15.2-76, -77 (ENR-06 ne vérifie que l'import).
8. **Refus au chargement et provenance de l'aléa** : C-09.1-03, -06 (PSK statique mal formé) ; C-04.3-09 à -12, -15, -16 (DRBG unique, faux fournisseur hors binaire livré) ; temps constant C-09.1-16, C-13-57, C-15.2-59.

Autres : C-01-05, C-01-20/-21/-31, C-04.5-28, C-12.3-15, C-15.4-14, C-16-02/-13/-14/-16. Hors périmètre déclaré : frontière `classic` (C-01-13 à -17, C-15.1-03 à -05, C-19-06 à -09) et rotation Astra (C-15.4-15, -17).

## 7. Rapprochement avec l'arbitrage B01

- **Les 13 obligations de nature Cible** (AUT-03, ETAT-02, ETAT-03, ETAT-08, VIE-01, VIE-03, VIE-04, VIE-06, VIE-09, OBS-01, OBS-03, OBS-04, OBS-05) : l'énoncé nomme la part à instruire sur cible pour sept (ETAT-02 « pose réelle, acquittement », ETAT-03 « contrat du backend », VIE-03 « latence de la boucle », VIE-09 « essai », OBS-01 « mesures », OBS-04 « comportement réel de QUIC », OBS-05 « essais ») ; il se tait pour six (AUT-03, ETAT-08, VIE-01, VIE-04, VIE-06, OBS-03). Aucune n'est séparée en composante modèle et composante cible dans le texte ; l'agrégat reste ouvert (DEC-11), ce lot n'y change rien.
- **ETAT-03 et N3 (fraîcheur et appartenance).** Le catalogue distingue instant du handshake, de la pose et de l'observation (cat. l. 282), donc la fraîcheur temporelle, mais énonce l'appartenance au candidat dans la même phrase sans la séparer, et ne sépare pas les modes ; son paragraphe de frontière (l. 195-200) renvoie l'appartenance au « résultat recherché ». Les deux énoncés élémentaires par mode de DEC-12 ne sont pas présents (K-05).
- **N7 (revendications post-quantiques par objet et par mode).** Lignes 2657-2660 : aucune n'est conditionnée à `ml_kem` ; seule 2657 nomme un secret post-quantique (PSK), les trois autres sont des liaisons de signature ou de dérivation sans objet en `static_psk`. CLE-02 est la seule obligation post-quantique : ni grille objet (PSK, clés de transport, trafic capturé) ni mode `static_psk` (K-07).
- **N9** : tous les décomptes de ce fichier sont des décomptes d'énoncés, non de preuves.

## 8. Corrections proposées au champ `obligations` de l'index (non appliquées)

- **§17.1** (le champ actuel est une partie des retenues) : ajouter à C-17.1-03 FIL-02 ; -04 CLE-03, IDE-02 ; -05 AUT-01, FRA-01 ; -06 IDE-03 ; -07 AUT-01 ; -08 ETAT-09 ; -09 AUT-01, CLE-01 ; -11 CLE-06 ; -12 OBS-02, VIE-01 ; -13 OBS-03 ; -15 OBS-04 ; -16 VIE-05 ; -17 ETAT-07 ; -20 ETAT-05 ; -21 FIL-03, VIE-02 ; -22 VIE-05 ; -24 IDE-04 ; -27 ETAT-08 ; -29 CLE-05 ; -30 ENR-05 ; -32 FIL-02 ; C-17.1-01 +ETAT-02. Candidats initiaux à ne pas rattacher : ETAT-03 à C-17.1-01, OBS-02 à C-17.1-24 (aucun des deux n'est dans l'index actuel).
- **§17.2 et §17.3** : C-17.2-01 +AUT-01 ; C-17.2-04 +FIL-02, VIE-04, −FRA-04 ; C-17.2-05 et -08 −FRA-04 (sans obligation) ; C-17.2-10 +FRA-01 ; C-17.3-01 −OBS-01, +OBS-04 ; C-17.3-09 +CLE-05 ; C-17.3-11 +CLE-03.
- **Corps, clauses non couvertes** (retirer l'attache, la clause n'est pas portée par l'énoncé ; à instruire) : ETAT-09 sur C-01-20, -21, -31 (et FIL-01) ; OBS-01 sur C-01-05 ; CLE-06/CLE-04/CLE-05 sur C-04.3-09 à -12, -15, -16 ; VIE-03/VIE-06 sur C-04.5-28 ; VIE-04 sur C-07.5-08, -09, -14, -17, -44 ; CLE-03/CLE-04 sur C-09.1-03, -06, -16 ; VIE-06 sur C-12.1-25 à -29, C-12.4-16, -18, -22 ; VIE-05 sur C-12.2-11 ; VIE-03 sur C-12.3-15 ; VIE-02 sur C-12.3-29 à -32 ; VIE-01 sur C-13-08 ; ETAT-02 sur C-13-82, -84 ; ENR-03/CLE-05 sur C-15.2-59 ; ENR-06 sur C-15.2-76, -77 ; IDE-03 sur C-15.4-14 ; CLE-05 sur C-16-02, -13, -14, -16.
- **Hors périmètre déclaré** : retirer ETAT-09 de C-01-13 à -15 et C-19-06 à -09, ENR-06 de C-15.1-03 à -05, IDE-03 de C-15.4-15, -17.
- **Ajouts** : aucune obligation à ajouter au catalogue (hors périmètre de ce lot) ; les exigences du §6 sont à instruire par AUD-04 à AUD-06.

## 9. Auto-contrôle et ce qui n'a pas été fait

- **Entrées rouvertes** : les 6 écarts, les champs plus faibles et plus forts, les 2 retraits et la cause de chaque `à préciser` ont été rouverts dans le catalogue et dans le contrat aux lignes citées ; les tensions du contrat reprises des README de l'index (pt 1, 7, 11, 16, 20, 33, 41, 58) n'ont pas été re-vérifiées une à une. Corrigés : une vingtaine de numéros de lignes erronés (par exemple l. 1011 devenu l. 1024, l. 1287-1288 devenu l. 1286-1287, l. 2205 devenu l. 2211, l. 756 devenu l. 741) et l'attribution de l. 548 à « désactivées » (l. 551).
- **Douze obligations fidèles tirées (graine 7041)** : OBS-02, ENR-01, VIE-01, FIL-01, FRA-02, ENR-07, FIL-03, FIL-02, CLE-01, ETAT-04, ETAT-08, VIE-02, relues avec recherche active d'un écart. Défaut trouvé : **OBS-02**, passée de `fidèle` à `à préciser` (K-11) ; les onze autres sont maintenues (notes de lecture dans `comparison`).
- **Non fait** : relecture indépendante ; relecture ligne à ligne des 741 exigences ; HYP et MEN rapprochés ; ROTATION-CERTIFICATS.md, ADR-005, TESTING.md et le Rust non lus ; aucun modèle ni verdict de preuve ; les 32 lignes du §17.1 comparées à l'état du Rust non vérifié ; ni catalogue, ni contrat, ni NORMATIVE-COVERAGE.md, ni index modifiés.

## 10. Sortie de `check_coverage.py` (telle quelle, code de sortie 0)

```text
claims: 56 ({'17.1': 33, '17.2': 10, '17.3': 13}); obligations: 51
coverage of 17.1 rows (32 claims): {'partielle': 11, 'complète': 21}
coverage of all claims: {'partielle': 17, 'complète': 26, 'hors vérification formelle': 13}
verdicts: {'écart': 6, 'à préciser': 28, 'fidèle': 17}
comparison fields not identical: {'obligation plus faible': 16, 'obligation plus forte': 7, 'non comparable': 23, 'contrat muet': 7}
candidate verdicts: {'à compléter': 4, 'confirmé': 59, 'à retirer': 2}
uncovered clauses by motif: {'non couverte : à instruire': 45, "détail d'encodage couvert par une obligation de niveau supérieur": 10, 'hors périmètre déclaré': 13, "exigence d'exploitation ou de test": 52}
errors: 0
```
