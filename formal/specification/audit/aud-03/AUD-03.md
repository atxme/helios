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
  Corrigé après la revue indépendante REVIEW-B05-AUD-03.md (accepté sous corrections ; voir §11) ; corrections non re-vérifiées par le relecteur. repo_sha ci-dessus = tête de départ du lot ; la revue repose sur 74bcdb8a. Le contrôle mécanique garantit identifiants, énumérations, bornes de lignes et cohérence interne, pas la justesse des comparaisons.
  Les 741 exigences du corps (index §1 à §15, §16, §18, §19) n'ont pas été relues une à une contre le contrat : la partie « non couverte » procède des résumés de l'index et des énoncés des obligations ; les clauses rattachées par l'index à une obligation sont tenues pour couvertes quand l'énoncé de l'obligation les porte, sans autre preuve.
  ROTATION-CERTIFICATS.md, ADR, TESTING.md, le Rust et les modèles formels ne sont pas lus ; aucune obligation n'est instruite. Les HYP et MEN ne sont pas rapprochées clause par clause.
reviewer: relecteur indépendant, distinct du producteur Claude Sonnet 5.5 (à désigner)
artifacts: n/a (aucun artefact hors Git)
---

**Statut de revue.** Accepté avec réserves par le relecteur indépendant
([REVIEW-B05-AUD-03.md](REVIEW-B05-AUD-03.md), contre-revue du commit
`93663798`). Quatre points « à corriger » restent ouverts et ne sont pas
appliqués dans ce texte : la note L-01 (plancher sans preuve de handshake)
manque dans l'`issue` d'`ETAT-04` ; quatre rattachements sont de complaisance
(C-15.2-28, C-12.3-42, C-03.3-08, C-13-60) ; cinq clauses ne sont ni
rattachées ni listées (C-07.6-21, C-07.5-10, C-07.6-06, C-13-05, C-18-02) ;
le script ne valide pas le champ `group` et se contourne par les rôles
`condition` et `exception`. Lecture pour l'aval : `coverage: complète` est un
décompte d'énoncés, pas une couverture de preuve ; `fidèle` signifie « fidèle
sur ce que l'obligation énonce », ni couverture de toute la revendication ni
conformité de l'implémentation ; environ 10 % des rattachements nouveaux
peuvent être trop larges.

# AUD-03 / B05 : matrice clause-obligation vérifiée, §17 du contrat v5

Fichiers : `coverage.yaml` (matrice : 56 revendications, 51 obligations, exigences non couvertes), `check_coverage.py` (contrôle), ce fichier. **Un décompte de couverture n'est pas une couverture de preuve** (arbitrage B01, N9) : « complète » dit seulement que l'énoncé d'au moins une obligation porte la revendication ; aucune obligation n'a été instruite ni prouvée. Les comparaisons sont faites texte contre texte, après réouverture du contrat aux lignes citées (baseline `fced071d`, 3145 lignes) ; le champ `obligations` de l'index AUD-01 est une proposition, ici contrôlée.

## 1. Synthèse chiffrée

| Mesure | Valeur |
| --- | --- |
| Lignes du §17.1 (32) | complète 15, partielle 17, aucune 0 |
| §17.2 (10 énoncés) | complète 3, partielle 5, hors vérification formelle 2 ; §17.3 (13) : 10 non-revendications (hors vérification formelle), 2 énoncés positifs complets (-08, -12), 1 partiel (-13) |
| Obligations (51) | fidèle 23, à préciser 24, écart 4 |
| Champs de comparaison non identiques (204 champs) | plus faible 17, plus forte 1, non comparable 26, contrat muet 2 |
| Candidats initiaux (NORMATIVE-COVERAGE.md, 65 attaches) | confirmés 60 (plusieurs en soutien partiel), à retirer 1 (OBS-02 ligne 2680 ; ETAT-03 ligne 2657 conservé en support partiel après revue), à compléter 4 ; ajoutés : 9 attaches sur le §17.1 |
| Exigences hors rattachement (148 clauses listées ; les 168 clauses signalées en revue examinées une à une, dont 131 rattachées) | à instruire 69 clauses, soit 23 lacunes distinctes ; exploitation/test 59, hors périmètre 5, détail d'encodage 15 |
| Écarts numérotés | K-01 à K-19 (K-10 retiré), L-01 à L-07 |

## 2. Tableau §17.1 : revendication, obligations retenues, couverture, résidu

Rôle : P principal, p partiel, s support ; `+` = ajoutée par ce lot ; `-` = candidat à retirer.

| Clause (l.) | Revendication | Obligations retenues | Couverture | Résidu |
| --- | --- | --- | --- | --- |
| 17.1-01 (2657) | protection du premier handshake | CLE-02(P) ETAT-02(p) ETAT-03(s) | partielle | mode `static_psk` (aucune protection post-quantique du PSK statique) ; ordre cô… |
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
| 17.1-14 (2670) | Source UDP falsifiée | OBS-03(P) | partielle | « avant TLS » : OBS-03 parle d'« opérations protégées par validation d'adresse… |
| 17.1-15 (2671) | Abus CPU par source réelle | OBS-03(P) OBS-04(s) | partielle | granularité de comptage par adresse (IPv4, `/64`) ; durée et nature (glissante… |
| 17.1-16 (2672) | Rétention des permis QUIC | OBS-03(P) FRA-01(p)+ VIE-05(p) | complète | none |
| 17.1-17 (2673) | Concurrence par pair | ETAT-01(P) ETAT-07(p) | complète | none |
| 17.1-18 (2674) | PSK annoncé avant pose | ETAT-02(P) | complète | none |
| 17.1-19 (2675) | Confirmation sans clé WireGuard | ETAT-03(P) AUT-03(p) | partielle | mécanisme « progression du handshake vérifiée sur le backend gateway » (séquenc… |
| 17.1-20 (2676) | État incohérent après commit | ETAT-06(P) ETAT-05(p) | partielle | quantificateur universel sur tout échec postérieur à la signature (persistance… |
| 17.1-21 (2677) | Vieillissement d'un PSK | VIE-03(P) VIE-02(p) FIL-03(s)+ | partielle | durée de vie de 24 h : valeur absente de VIE-03 (portée par la durée signée, FI… |
| 17.1-22 (2678) | Slot conservé pour un pair disparu | VIE-06(P) VIE-05(p) | partielle | retrait effectif à 300 s (sûreté et vivacité) ; pose du keep-alive et refus d'a… |
| 17.1-23 (2679) | Tunnel mort après redémarrage gateway | VIE-07(P) ETAT-08(p) | partielle | déclencheur 150 s, condition de reçu `ml_kem`, exclusion de `static_psk`, borne… |
| 17.1-24 (2680) | Retrait demandé par un autre pair | VIE-04(P) IDE-04(s)+ OBS-02(-) | partielle | « certificat et signature du même pair » : VIE-04 n'égale pas le certificat et… |
| 17.1-25 (2681) | Ancien retrait rejoué contre un nouveau tunnel | VIE-04(P) ETAT-01(p) | complète | none |
| 17.1-26 (2682) | Fuite après échec Orion | VIE-09(P) | partielle | mécanisme « adaptateur conservé, paquets rejetés » non énoncé par VIE-09 (« pro… |
| 17.1-27 (2683) | Downgrade réseau | ETAT-09(P) ETAT-04(p) ETAT-08(p) | partielle | élévation du plancher par une identité sans preuve de handshake (C-13-93, l. 23… |
| 17.1-28 (2684) | Vol du fichier d'identité Windows | OBS-05(p) | partielle | mécanisme DPAPI et liaison au compte : essai sur cible (C-20.2-35) ; poste comp… |
| 17.1-29 (2685) | Fuite de clé privée à l'enrôlement | ENR-07(P) CLE-05(p) | complète | none |
| 17.1-30 (2686) | Demande d'enrôlement non autorisée ou rejouée | ENR-02(P) ENR-04(P) ENR-05(p) | complète | none |
| 17.1-31 (2687) | Absence de possession WireGuard | ENR-03(P) | complète | none |
| 17.1-32 (2688) | Substitution du document d'enrôlement | ENR-06(P) ENR-01(P) FIL-02(s) | complète | none |

§17.2 (C-17.2-01 à -10) : `-01` partielle (AUT-01 omet l'horodatage, K-02) ; `-02`, `-07`, `-09` complètes (FRA-04, FRA-02) ; `-03`, `-04`, `-06`, `-10` partielles (lien à la dérivation, absence d'horodatage du `release`, ordre « avant toute cryptographie », « impossible » : probabilité de collision) ; `-05` et `-08` hors vérification formelle (présentation ; message d'exploitation). C-17.1-33 : historique v4.

## 3. Tableau §17.3 : non-revendications et risque de sur-revendication

| Clause | Énoncé | Obligations liées | Risque de sur-revendication |
| --- | --- | --- | --- |
| 17.3-01 | ne prétend pas empêcher un déni de service par botnet ou satu… | OBS-03 OBS-04 | faible : OBS-03/OBS-04 parlent de bornes d'admission ; cat. l. 160-161 (« le déni de service sur les ressources et la progression ») est une couvertu… |
| 17.3-02 | ne prétend pas détecter immédiatement la disparition d'un cli… | VIE-06 | none : VIE-06 ne revendique aucun délai de détection ; MEN-19 le sépare |
| 17.3-03 | ne prétend pas détecter la disparition d'un client si le pair… | VIE-06 | none : VIE-06 cite la dépendance ; en revanche le contrat pose le keep-alive côté gateway (C-12.1-15) et aucune obligation ne le couvre |
| 17.3-04 | ne prétend pas garantir que les deux bouts s'accordent sur le… | ETAT-06 VIE-07 | faible : AUT-02 et FRA-03 portent la nature « Accord » ; une propriété « commit signé implique Orion Up » contredirait la non-revendication ; MEN-25… |
| 17.3-05 | ne prétend pas empêcher la perte du commit : elle est tolérée. | ETAT-06 VIE-07 | faible : même risque que C-17.3-04 pour AUT-03 (« déclare la négociation terminée après vérification du commit ») ; VIE-07 « le client peut rétablir… |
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
| AUT-02 | à préciser | = ? = = | « Relier aux messages précédents » (cat. l. 258) est ambigu : fidèle si lu comme liaison par `transaction_id`… | K-09 |
| AUT-03 | fidèle | = = = ? | aucun écart relevé | - |
| CLE-01 | fidèle | = = = = | aucun écart relevé | - |
| CLE-02 | à préciser | = ? = = | Le contrat revendique la protection du premier handshake sans condition de mode (l. 414-415, 2657) ; l'obliga… | K-07 |
| CLE-03 | à préciser | ? ? = = | La revendication du contrat « ne peut plus relier deux transactions » (l. 1412-1413) n'est qu'« évaluée » par… | K-16 |
| CLE-04 | fidèle | = = = ? | aucun écart relevé | - |
| CLE-05 | à préciser | = − = = | Le PSK statique « ne circule jamais dans le protocole » (contrat l. 1366-1367) et les règles 1 et 3 de §16 (l… | K-16 |
| CLE-06 | fidèle | = = = = | aucun écart relevé | - |
| ENR-01 | fidèle | = = = = | aucun écart relevé | - |
| ENR-02 | à préciser | = − ? = | La liste des champs liés (l. 238) est plus étroite que les octets signés de l'invitation (contrat l. 2534-254… | K-13 |
| ENR-03 | à préciser | = ? = = | Le refus d'un résultat X25519 nul n'a pas d'acteur dans le catalogue ; le contrat l'attribue à Orion (l. 2495… | K-14 |
| ENR-04 | fidèle | = = = = | aucun écart relevé | - |
| ENR-05 | fidèle | = = = = | aucun écart relevé | - |
| ENR-06 | à préciser | = = ? = | Le traitement d'une transition de rotation entre l'invitation et le document est contradictoire (contrat l. 2… | K-14 |
| ENR-07 | fidèle | = = = = | aucun écart relevé | - |
| ENR-08 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-01 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-02 | à préciser | = = ? ? | « Pose réelle » (cat. l. 281) et « acquittement » (contrat l. 2294) ne sont pas équivalents sans le contrat d… | K-18 |
| ETAT-03 | à préciser | = ? = − | Contrat sous-spécifié, non obligation trop forte : il mémorise l'observation « immédiatement avant la pose »… | K-05 |
| ETAT-04 | fidèle | = = = = | aucun écart relevé | L-01 |
| ETAT-05 | écart | − = + = | La cause exclusive (« si, et seulement si », contrat l. 1636-1637) n'est pas dite, et la « responsabilité de… | K-04 |
| ETAT-06 | écart | − = = = | Le quantificateur du contrat (aucun rollback après l'émission du commit, tout échec postérieur à la signature… | K-03 |
| ETAT-07 | fidèle | = = = ? | aucun écart relevé | - |
| ETAT-08 | fidèle | = = = = | aucun écart relevé | - |
| ETAT-09 | à préciser | = − ? = | Les trois cas de downgrade côté Orion (contrat l. 2367-2370) sont subsumés sans être nommés ; le plancher d'u… | K-18 |
| FIL-01 | fidèle | = = ? = | aucun écart relevé | - |
| FIL-02 | fidèle | = = = = | aucun écart relevé | - |
| FIL-03 | fidèle | = = = = | aucun écart relevé | - |
| FRA-01 | fidèle | = = = = | aucun écart relevé | - |
| FRA-02 | fidèle | = = = = | aucun écart relevé | - |
| FRA-03 | fidèle | = = = = | aucun écart relevé | - |
| FRA-04 | à préciser | = = − ? | L'ordre « avant toute vérification cryptographique » et le lien de l'horodatage à la dérivation (contrat l. 2… | K-18 |
| IDE-01 | écart | − = = = | L'obligation (cat. l. 250) exige moins que le contrat (l. 563) : le contrat interdit la reprise TLS et le 0-R… | K-01 |
| IDE-02 | à préciser | = − = = | L'unicité des empreintes n'est pas dite « génération active et suivante comprises » (contrat l. 481) ; MEN-27… | K-15 |
| IDE-03 | à préciser | = ? ? = | L'appariement TLS/PQ « même génération » (cat. l. 252) n'est pas énoncé par le contrat (l. 479-481) ; chevauc… | K-15 |
| IDE-04 | à préciser | = = = − | La « fenêtre de validité » (cat. l. 253) ne reprend ni la borne de 825 jours ni `not_before <= not_after` (co… | K-15 |
| OBS-01 | à préciser | = ? = = | L'énoncé ne distingue pas les observateurs (contrat l. 866-867 : `internal` n'est observable que par un pair… | K-18 |
| OBS-02 | à préciser | = = = ? | L'incohérence est dans le contrat (l. 1132 « jamais » contre 500, l. 1142, distinguable de 204 pour le pair a… | K-11 |
| OBS-03 | à préciser | = − − = | La clé de comptage par adresse (IPv4 ou préfixe IPv6 `/64`, contrat l. 741) et les trois événements de libéra… | K-12 |
| OBS-04 | fidèle | = = = = | aucun écart relevé | - |
| OBS-05 | à préciser | ? ? = = | La revendication « DPAPI lié au compte » (contrat l. 2684) n'est pas nommée et le corps n'en décrit pas le mé… | K-19 |
| VIE-01 | fidèle | = = = = | aucun écart relevé | - |
| VIE-02 | fidèle | = = = ? | aucun écart relevé | - |
| VIE-03 | fidèle | = = = = | aucun écart relevé | - |
| VIE-04 | à préciser | = − = = | La comparaison de la clé gateway du corps à l'identité locale (contrat l. 1109) et l'ordre des vérifications… | K-17 |
| VIE-05 | à préciser | − = = = | La liste des causes de retrait du PSK `ml_kem` est exclusive dans le contrat (l. 1819-1820 « et seulement ceu… | K-08 |
| VIE-06 | à préciser | − = = − | Le retrait à 300 s d'âge de handshake (contrat l. 2063-2065) n'est pas énoncé comme tel et la pose du keep-al… | K-08 |
| VIE-07 | à préciser | = = ? = | La borne des tentatives n'est pas fixée (contrat l. 1660, 1929-1931, 2155-2161 divergents, Q-02) ; le déclenc… | K-08 |
| VIE-08 | à préciser | = ? = ? | Critère d'atteignabilité (« chaque chemin applicable ») et conditions de progression propres au modèle, sans… | K-17 |
| VIE-09 | à préciser | ∅ ∅ = = | Le mot « annoncée » (cat. l. 302) renvoie à l'annonce du contrat (l. 1655-1658, échec après la pose locale) ;… | K-06 |

## 5. Écarts

Chaque écart cite le catalogue (« cat. ») et le contrat aux lignes de la baseline ; ils n'arbitrent rien et ne proposent aucune réécriture. Détail champ par champ : `coverage.yaml`, `obligations[].comparison`. Révisés après la revue B05 (§11).

- **K-01 · IDE-01, plus faible.** Cat. l. 250 « Ni reprise ni 0-RTT ne réintroduisent une identité ancienne » ; contrat l. 563 « La reprise TLS et le 0-RTT sont interdits » (l. 551 « désactivées »).
- **K-02 · AUT-01, plus faible.** Cat. l. 257 omet `timestamp_unix` et `client_nonce`, signés (contrat l. 1286-1287). Seul `timestamp_unix` est revendiqué par une ligne §17 (2665, 2694-2695) ; `client_nonce` ne l'est par aucune.
- **K-03 · ETAT-06, plus faible.** Cat. l. 285 : trois événements ; contrat l. 1516-1517, 1616-1617 : « aucun rollback après l'émission », « un échec après la signature ... ne retombe jamais sur le slot ». Écart de quantificateur, non de population.
- **K-04 · ETAT-05, plus faible et plus forte.** « si, et seulement si » (l. 1636-1637) absent de cat. l. 284 ; « responsabilité de nettoyage » sans clause de corps (aucune occurrence ; garde de destruction au préambule l. 31-34, statut non tranché).
- **K-05 · ETAT-03, contrat sous-spécifié (verdict à préciser).** Le contrat affirme la conclusion (l. 1608-1612, 2330-2333) que cat. l. 282 reprend et demande de justifier par le contrat du backend (HYP-09, HYP-18) : quantificateur identique, hypothèses plus faibles (obligation conditionnelle). Il mémorise l'observation « immédiatement avant la pose » (l. 1601-1604, 2288-2290) et exige une séquence strictement supérieure : une observation tardive d'un handshake antérieur à la pose passe ce test (L-03). Fraîcheur, appartenance et modes ne sont pas séparés (DEC-12 ; contrat l. 1596-1597). Un contre-exemple sous le contrat d'interface le plus permissif se rapporte « contredite dans le modèle » avec sa portée (DEC-11).
- **K-06 · VIE-09, à préciser.** Cat. l. 302 « protection de routage **annoncée** » : le contrat l'annonce pour l'échec après la pose locale (l. 1655-1658) ; il est muet avant la pose et après trois échecs (l. 1663-1664). Démontage à la déconnexion (l. 1075-1087, 1831-1833) : hors sujet.
- **K-07 · Contrat : lignes 2657-2660 et §2.1.** Défaut du contrat, non de CLE-02 : protection du premier handshake (l. 414-415, 2657) sans condition de mode alors que clé KEM, ciphertext et HKDF ne valent qu'en `ml_kem` (l. 1437-1440). CLE-02, limité à `ml_kem`, suit B01 N7 (aucune revendication PQ en `static_psk`) ; seule la grille objet × mode manque.
- **K-08 · VIE-05, VIE-06, VIE-07.** « et seulement ceux-là » (l. 1819-1820) ; retrait à 300 s (l. 2063-2065) et pose du keep-alive (l. 1778-1779, 1798-1802) ; bornes de tentatives incompatibles (l. 1660, 1929-1931, 2155-2161 ; Q-02) et déclencheur à 150 s (l. 2144-2147).
- **K-09 · AUT-02, non comparable.** « Relier aux messages précédents » (cat. l. 258) : fidèle si lu comme liaison par `transaction_id` et challenge (l. 1306-1307, 1321-1333), plus fort si lu comme accord sur le contenu.
- **K-10 · retiré.** Corps muet sur la comparaison du commit par Orion (l. 1064-1065, 2337) mais §17.1 l. 2663 la revendique « des deux côtés » : FRA-03 et ETAT-06 sont fidèles sur ce point.
- **K-11 · OBS-02, contrat incohérent.** « ne révèlent jamais l'état du slot » (l. 1132) contre 500 (l. 1142) ; cat. l. 309 renvoie à la convention entière.
- **K-12 · OBS-03, plus faible.** Cat. l. 310 « source » contre l. 741 (`/64`) ; libération du permis au premier de quatre événements (l. 782-784).
- **K-13 · ENR-02, plus faible.** Liste des champs liés plus étroite que les octets signés (cat. l. 238 ; contrat l. 2534-2547) ; tolérance de 300 s du préambule (l. 138-139) de statut non tranché.
- **K-14 · ENR-03, ENR-06, contrat ambigu.** Acteur du refus de `Z` nul (l. 2495-2498 ; pt 41) ; transition de rotation (l. 2592-2594 contre préambule l. 153-154 ; pt 58) ; brouillon affiché (l. 2526-2528) contre signature vérifiée « avant d'afficher » (l. 2587).
- **K-15 · IDE-02, IDE-03, IDE-04.** « génération active et suivante comprises » (l. 481) ; appariement TLS/PQ (l. 479-481) ; 825 jours et `not_before <= not_after` (l. 528-529, plus faible) ; MEN-27 cite IDE-02 pour la résolution VIP, absente de son énoncé.
- **K-16 · CLE-03, CLE-05.** « évaluer » contre « ne peut plus relier » (l. 1412-1413) ; CLE-05 omet le PSK statique « jamais dans le protocole » (l. 1366-1367) et les règles 1 et 3 de §16 (l. 2640-2649).
- **K-17 · VIE-04, VIE-08.** VIE-04 : clé gateway du corps (l. 1109), ordre des vérifications, certificat et signature non égalés au pair issu de la source (l. 1107-1112) ; VIE-08 : conditions de progression et atteignabilité propres au modèle, sans pendant.
- **K-18 · ETAT-02, ETAT-09, FRA-04, OBS-01.** ETAT-02 pose réelle et acquittement (l. 2294) ; ETAT-09 : trois cas de downgrade d'Orion (l. 2367-2370), plancher `static_psk` ; FRA-04 : ordre « avant toute cryptographie » et lien à la dérivation (l. 2694-2702) ; OBS-01 : observateur non précisé (l. 866-867), non comparable.
- **K-19 · Revendications sans énoncé, candidats.** OBS-05 ne nomme ni DPAPI ni le vol de fichier (ligne 2684) ; C-17.2-04, -08 sans obligation ; candidat OBS-02 à retirer de la ligne 2680 ; ETAT-03 conservé en support partiel de la ligne 2657 (cat. l. 282 énonce qu'un handshake observé après la pose a employé le candidat, ce que le résidu demandait).
- **L-01 · plancher sans preuve de handshake.** C-13-93 (l. 2332-2333) « ni la committer ni relever le plancher » : cat. l. 282 ne parle que du commit, cat. l. 283 que de la durabilité ; un modèle où une identité sans clé WireGuard relève le plancher satisfait ETAT-03 et ETAT-04. Lignes 2675 et 2683 partielles.
- **L-02 · VIE-04, ligne 2680.** « du même pair » (§17.1 l. 2680 ; contrat l. 1107-1112) non énoncé par cat. l. 297 : ligne partielle.
- **L-03 · instant du handshake et instant d'observation** (intégré à K-05).
- **L-04 · C-11.2-17** (« une correction d'horloge ne peut pas fabriquer une preuve », l. 1605-1606) : aucune obligation ; ajouté aux lacunes.
- **L-05 · C-12.2-33, -36** (aucun `release` sans commit vérifié ni tunnel) : ajoutés aux lacunes.
- **L-06 · contradictions internes** (clause rattachée `fonde` et listée non couverte : C-07.5-17, C-12.2-11, C-09.1-16, C-13-93) : corrigées ; contrôle ajouté au script.
- **L-07 · ETAT-07** : points de réévaluation de la révocation absents du contrat (MEN-06) ; hypothèses `non comparable`.

## 6. Exigences du corps à instruire

148 clauses listées dans `coverage.yaml` ; **69 clauses « non couverte : à instruire », soit 23 lacunes distinctes** (champ `group` : sous-phrases de clauses sœurs regroupées). Les 168 clauses signalées en revue (143 exigences, 25 `security-claim`) ont été examinées une à une, contrat rouvert aux `lines` : 131 rattachées à l'obligation dont l'énoncé les porte, les autres listées (lacunes ou autres motifs). Les huit lacunes les plus importantes :

1. **Keep-alive posé par la gateway** : C-12.1-19, -23, -25 à -29, C-12.4-16, -17, -18. Prémisse de la ligne 2678 et de C-17.3-03.
2. **Socket de négociation hors tunnel avant la montée de l'interface** : C-13-07, -08 (« ML-KEM avant WireGuard », ligne 2657).
3. **Plancher non relevé sans preuve de handshake** : C-13-93 (L-01) ; horloge qui ne fabrique pas de preuve : C-11.2-17 (L-04).
4. **Causes exclusives de retrait du PSK `ml_kem`** : C-12.2-11 ; aucun `release` sans commit ni tunnel : C-12.2-33, -36 ; `release` avant démontage : C-07.5-04, C-12.2-19.
5. **Drapeau `preshared_key_is_negotiated`** : C-13-82, -84.
6. **`release` : clé gateway, ordre, adresse** : C-07.5-14, -17, -44 ; C-07.5-07, -08, -09, -10, C-07.6-06, -24.
7. **Déclencheurs d'Orion** : C-12.3-29 à -33, C-12.4-22 ; cycle de vie du PSK statique : C-12.2-03, -04.
8. **Frontière `classic`** (reclassée de « hors périmètre » : cat. l. 13-14 en fait une frontière de version et de profil, ETAT-09 n'en porte que la conversion) : C-01-13, -14, C-09-04, -06, C-15.1-03 à -05, C-19-06 à -09 ; signature du brouillon `.orion` : C-15.2-76, -77.

Autres lacunes : provenance de l'aléa (C-04.3-09 à -12, -15, -16, -38, -39), PSK statique au chargement (C-09.1-03, -06), temps constant (C-09.1-16, C-13-57, C-15.2-59), validation de profil (C-01-20, -21, -31), C-01-05, C-04.5-28, C-12.3-15, C-15.4-14, C-16-02, -13, -14, C-07.6-21. Retirés : C-16-16 (faux positif : « diagnostics », cat. l. 273), C-13-05, C-18-02 (couverts).

## 7. Rapprochement avec l'arbitrage B01

- **Les 13 obligations de nature Cible** (AUT-03, ETAT-02, ETAT-03, ETAT-08, VIE-01, VIE-03, VIE-04, VIE-06, VIE-09, OBS-01, OBS-03, OBS-04, OBS-05) : l'énoncé nomme la part à instruire sur cible pour sept (ETAT-02 « pose réelle, acquittement », ETAT-03 « contrat du backend », VIE-03 « latence de la boucle », VIE-09 « essai », OBS-01 « mesures », OBS-04 « comportement réel de QUIC », OBS-05 « essais ») ; il se tait pour six (AUT-03, ETAT-08, VIE-01, VIE-04, VIE-06, OBS-03). Aucune n'est séparée en composante modèle et composante cible dans le texte ; l'agrégat reste ouvert (DEC-11), ce lot n'y change rien.
- **ETAT-03 et N3 (fraîcheur et appartenance).** Le catalogue distingue l'instant du handshake, de la pose et de l'observation et demande de justifier la relation par le contrat du backend (cat. l. 282, 195-200) ; il ne sépare pas fraîcheur et appartenance par mode (DEC-12). Le défaut est dans le contrat, qui conclut l'usage du candidat d'un test de séquence insuffisant (K-05, L-03).
- **N7 (revendications post-quantiques par objet et par mode).** Lignes 2657-2660 : aucune n'est conditionnée à `ml_kem` ; seule 2657 nomme un secret post-quantique (PSK), les trois autres sont des liaisons sans objet en `static_psk`. Le défaut est dans le contrat (K-07) ; CLE-02, limité à `ml_kem`, est conforme à N7 et n'a pas de grille objet (PSK, clés de transport, trafic capturé).
- **N9** : tous les décomptes de ce fichier sont des décomptes d'énoncés, non de preuves.

## 8. Corrections proposées au champ `obligations` de l'index (non appliquées)

- **§17.1** (le champ actuel est une partie des retenues) : ajouter à C-17.1-03 FIL-02 ; -04 CLE-03, IDE-02 ; -05 AUT-01, FRA-01 ; -06 IDE-03 ; -07 AUT-01 ; -08 ETAT-09 ; -09 AUT-01, CLE-01 ; -11 CLE-06 ; -12 OBS-02, VIE-01 ; -13 OBS-03 ; -15 OBS-04 ; -16 VIE-05 ; -17 ETAT-07 ; -20 ETAT-05 ; -21 FIL-03, VIE-02 ; -22 VIE-05 ; -24 IDE-04 ; -27 ETAT-08 ; -29 CLE-05 ; -30 ENR-05 ; -32 FIL-02 ; C-17.1-01 +ETAT-02, +ETAT-03 (support partiel). Candidat à ne pas rattacher : OBS-02 à C-17.1-24 (absent de l'index actuel).
- **§17.2 et §17.3** : C-17.2-01 +AUT-01 ; C-17.2-04 +FIL-02, VIE-04, −FRA-04 ; C-17.2-05 et -08 −FRA-04 (sans obligation) ; C-17.2-10 +FRA-01 ; C-17.3-01 −OBS-01, +OBS-04 ; C-17.3-09 +CLE-05 ; C-17.3-11 +CLE-03.
- **Corps, clauses non couvertes** (retirer l'attache, la clause n'est pas portée par l'énoncé ; à instruire) : ETAT-09 sur C-01-20, -21, -31 (et FIL-01) ; OBS-01 sur C-01-05 ; CLE-06/CLE-04/CLE-05 sur C-04.3-09 à -12, -15, -16 ; VIE-03/VIE-06 sur C-04.5-28 ; VIE-04 sur C-07.5-08, -09, -14, -17, -44 ; CLE-03/CLE-04 sur C-09.1-03, -06, -16 ; VIE-06 sur C-12.1-25 à -29, C-12.4-16, -18, -22 ; VIE-05 sur C-12.2-11 ; VIE-03 sur C-12.3-15 ; VIE-02 sur C-12.3-29 à -32 ; VIE-01 sur C-13-08 ; ETAT-02 sur C-13-82, -84 ; ENR-03/CLE-05 sur C-15.2-59 ; ENR-06 sur C-15.2-76, -77 ; IDE-03 sur C-15.4-14 ; CLE-05 sur C-16-02, -13, -14, -16.
- **Hors périmètre déclaré** : retirer ETAT-09 de C-01-13 à -15 et C-19-06 à -09, ENR-06 de C-15.1-03 à -05, IDE-03 de C-15.4-15, -17.
- **Ajouts** : aucune obligation à ajouter au catalogue (hors périmètre de ce lot) ; les exigences du §6 sont à instruire par AUD-04 à AUD-06.

## 9. Auto-contrôle et ce qui n'a pas été fait

- **Entrées rouvertes** : écarts, champs plus faibles et plus forts, retraits, cause de chaque `à préciser` ; tensions reprises des README de l'index (pt 1, 7, 11, 16, 20, 33, 41, 58) non re-vérifiées une à une. Une vingtaine de numéros de lignes corrigés en première passe.
- **Douze obligations fidèles tirées (graine 7041)** : OBS-02, ENR-01, VIE-01, FIL-01, FRA-02, ENR-07, FIL-03, FIL-02, CLE-01, ETAT-04, ETAT-08, VIE-02 ; défaut trouvé : OBS-02 (devenue `à préciser`).
- **Non fait** : relecture indépendante des corrections ; relecture ligne à ligne des clauses rattachées par l'index sans être citées (425 clauses) ; HYP et MEN rapprochés ; ROTATION-CERTIFICATS.md, ADR-005, TESTING.md, Rust non lus ; aucun modèle ni verdict de preuve ; ni catalogue, ni contrat, ni NORMATIVE-COVERAGE.md, ni index, ni `REVIEW-B05-AUD-03.md` modifiés.

## 10. Sortie de `check_coverage.py` (telle quelle, code de sortie 0)

```text
claims: 56 ({'17.1': 33, '17.2': 10, '17.3': 13}); obligations: 51
coverage of 17.1 rows (32 claims): {'partielle': 17, 'complète': 15}
coverage of all claims: {'partielle': 23, 'complète': 20, 'hors vérification formelle': 13}
verdicts: {'écart': 4, 'à préciser': 24, 'fidèle': 23}
comparison fields not identical: {'obligation plus faible': 17, 'non comparable': 26, 'obligation plus forte': 1, 'contrat muet': 2}
candidate verdicts: {'à compléter': 4, 'confirmé': 60, 'à retirer': 1}
uncovered clauses by motif: {'non couverte : à instruire': 69, "détail d'encodage couvert par une obligation de niveau supérieur": 15, "exigence d'exploitation ou de test": 59, 'hors périmètre déclaré': 5} ; distinct gaps to instruct: 23
errors: 0
```

## 11. Corrections après revue B05 (`REVIEW-B05-AUD-03.md` : accepté sous corrections)

| Constat | Action |
| --- | --- |
| B1 · K-05, ETAT-03 | Quatre axes refaits : quantificateur identique, hypothèses plus faibles, population non comparable ; verdict `à préciser` (contrat sous-spécifié, L-03) ; « faux positif » supprimé, DEC-11 cité |
| B2 · L-01, C-13-93 | Écart L-01 ajouté ; lacune « plancher sans preuve » ; lignes 2675 et 2683 partielles |
| B3, B4 · 2680, 2675 + 2670, 2677, 2682, 2683 | Règle appliquée : `complète` seulement si `gap` des principales = none ; contrôle ajouté au script ; 6 lignes passées partielles |
| K-02, K-06, K-07, K-09, K-10, K-11, K-13, K-15, K-16, K-17, K-18, K-19 | Resserrés (§5) ; §7 sur N7 corrigé ; K-10 retiré ; renvoi « voir K-11 » supprimé |
| Verdicts : ETAT-03, VIE-09, VIE-03 | ETAT-03 et VIE-09 `à préciser`, VIE-03 `fidèle` (« premier seuil » = « le premier atteint », l. 1879-1881) |
| 7 verdicts discutables | CLE-04 fidèle (consigne de documentation) ; CLE-06 fidèle (préambule = état d'implémentation) ; ENR-04 fidèle (HYP-05, §17.1 l. 2686) ; ENR-05 fidèle (`revoked` = retiré, pas de conflit) ; FRA-03 fidèle (§17.1 l. 2663) ; VIE-08 `à préciser` (atteignabilité sans pendant) ; AUT-02 `à préciser`, population non comparable |
| Champs à rebours | OBS-01 population non comparable ; VIE-09 exceptions identique ; VIE-06 hypothèses plus faible ; IDE-04 hypothèses plus faible ; FRA-03, ETAT-06, VIE-03 « contrat muet » retirés ; réserves AUT-03, ETAT-07, VIE-02, FIL-01 notées (non comparable) |
| « plus forte » et « contrat muet » (tous relus) | plus forte : ETAT-05 (nettoyage) seul maintenu ; contrat muet : VIE-09 (quantificateur, population) seuls maintenus |
| L-02 à L-07 | L-02 intégré (2680 partielle) ; L-03 dans K-05 ; L-04, L-05 ajoutés aux lacunes ; L-06 : contrôle au script, rôles conflictuels ramenés à `condition` ; L-07 ETAT-07 hypothèses non comparable |
| Exigences non couvertes | C-16-16 retiré ; champ `group` et 23 lacunes distinctes ; frontière `classic` reclassée ; 168 clauses examinées une à une (131 rattachées) |
| §17.3 | deux risques `faible` ajoutés (C-17.3-01 ; C-17.3-04, -05) |
| Script | contrôles L-06, `gap` des principales, `group` ; sortie §10 |

**Contesté** : le retrait d'ETAT-03 comme candidat de la ligne 2657 n'est plus défendu : cat. l. 282 énonce l'usage du candidat par un handshake observé, ce que le résidu inscrit demandait ; support partiel conservé, ligne partielle. Aucun autre constat contesté ; K-19 (retrait d'OBS-02) confirmé par le relecteur. Le verdict `à préciser` d'AUT-02 est maintenu avec une population non comparable plutôt que `fidèle`.

| Décompte | Avant | Après |
| --- | --- | --- |
| §17.1 : complète / partielle / aucune | 21 / 11 / 0 | 15 / 17 / 0 |
| Obligations : fidèle / à préciser / écart | 17 / 28 / 6 | 23 / 24 / 4 |
| Champs : plus faible / forte / non comparable / muet | 16 / 7 / 23 / 7 | 17 / 1 / 26 / 2 |
| Candidats : confirmés / à compléter / à retirer | 59 / 4 / 2 | 60 / 4 / 1 |
| Lacunes à instruire : clauses (lacunes distinctes) | 45 (non regroupées) | 69 (23) |
