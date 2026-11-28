---
task: AUD-01
batch: B04a
repo_sha: 0bc43c3c3e9b32c627ad2cecbb76e8b9e995fc2d   # tête de campagne au début du lot (branche formal-v5/aud-01-b04a, créée à ce SHA) ; contrat lu à la baseline_revision fced071d8946c6a9c04ce050b06a9d36b11aafc3, inchangé à la tête
inputs:
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # lignes 1509-2621 lues en entier
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md (identique à HEAD:)
  - path: formal/ACCEPTANCE-CRITERIA.md
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md   # section Obligations seule (l. ~202-313)
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/audit/aud-01/README.md   # §1 (mode d'emploi, §1.5 modalités), §6, §8
    git_blob_or_sha256: b69d5b85556468f60831c3da136d22ec8d517e23
  - path: formal/specification/audit/aud-01/REVIEW-B03.md   # les trois sections d'avis, lues en entier
    git_blob_or_sha256: dee3482d0d18250c40ba4b670b1fc80d73789275
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml   # format (60 premières lignes) et ids cités en notes
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/check_index.py   # inchangé
    git_blob_or_sha256: 974922c54c0b4ee8ecfd76f55cebb5f906ab8003
  - path: formal/TASK-REGISTRY.yaml   # baseline_revision
    git_blob_or_sha256: 1a6a3cee82ad7fd9a7a8c44177351515eda02476
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-01/check_index.py formal/specification/audit/aud-01/clauses-11-15.yaml
bounds: n/a (lecture intégrale et manuelle des lignes 1509-2621 du contrat par tranches d'environ 200 lignes ; aucun outil de preuve, aucun build ; auto-contrôle : graine 4011, 60 entrées tirées plus toutes celles de §11.2 et §11.3)
verdict: ouverte
limits: >-
  Inventaire de §11 à §15 seulement (lignes 1509-2621) ; première lecture par le producteur ; revue indépendante rendue (REVIEW-B04a.md, « accepté sous corrections ») et corrections appliquées (§9), non re-vérifiées par le relecteur.
  Le contrôle mécanique garantit l'exactitude des ancres et des citations, pas l'exhaustivité ni la fidélité des résumés.
  Auto-contrôle par échantillon (103 entrées sur 647 relues contre le contrat) : les autres n'ont subi que des contrôles mécaniques (script, jetons du résumé dans la citation, mots-nombres, couverture, ids de renvoi).
  Rattachements aux obligations : propositions non validées. ROTATION-CERTIFICATS.md, TESTING.md, §16 à §22 et le code Rust non lus.
  Reprise possible : relecture par échantillonnage par un relecteur distinct, puis B04b.
reviewer: relecteur indépendant de REVIEW-B04a.md (Claude Sonnet 5.5, distinct du producteur) ; re-vérification des corrections à demander
artifacts: n/a (aucun artefact hors Git)
---

**Statut de revue.** Accepté avec réserves par le relecteur indépendant
([REVIEW-B04a.md](REVIEW-B04a.md), contre-revue du commit `e818ef20`). Cinq
constats mineurs restent ouverts et ne sont pas corrigés : N1 (intervalles
trop serrés de C-12.3-98 et C-12.3-85), N2 (C-12.4-21 mêle négation et partie
positive), N3 (C-15.3-11, C-15.2-17, C-15.2-23, C-15.3-03, C-15.3-04 :
contraintes de format classées `is`), N4 (C-11.2-05 répète l'étape 4b), N5
(glose dans C-12.3-84). Réserves R1 à R7 de la revue à appliquer par tout lot
aval : ne jamais filtrer sur `must` seul ; ne pas figer dans un modèle l'ordre
démontage/zéroïsation, le sens d'« émission » du commit ni « valide » dans
« jamais deux PSK valides » ; trois numérotations d'étapes coexistent.

# AUD-01 / B04a : index des clauses du contrat v5, §11 à §15

Fichiers : `clauses-11-15.yaml` (l'index), ce `README-11-15.md`. `check_index.py` est inchangé : il accepte le
fichier tel quel et `clauses-01-10.yaml` passe toujours. Source : `docs/specification/NEGOCIATION-DE-CLE-V5.md`
à la baseline `fced071d` (3145 lignes) ; périmètre lu intégralement et dans l'ordre : lignes 1509 à 2621
(`## 11.` à la fin de `## 15.`, juste avant `## 16.`). Toutes les ancres sont celles de la baseline.

## 1. Conventions de ce lot

Format, champs, règle de modalité et lecture de `must` / `is` : identiques à `README.md` §1 (en particulier §1.5 et
les réserves de la revue B03 : ne jamais filtrer sur `must` seul). Précisions propres à ce lot :

1. Ids : `C-<section>-<nn>` avec la section à deux chiffres au premier niveau (`C-11-01`). Les sous-titres non numérotés de §13 (« Étape 1 » à « Étape 9 ») et de §14 (« Gateway », « Orion », « Admission ») portent la section parente `13` / `14` et une numérotation continue. Le fichier est trié par début de ligne ; les ids suivent l'ordre de saisie (contigus par section).
2. Listes numérotées et séquences : une clause de tête quand le contrat dit « dans cet ordre » / « l'ordre est normatif » (C-11.2-01, C-13-12, C-13-33), puis une clause `ordering` / `must` par étape, dont le `summary` donne le rang et ce qu'elle précède. Un énoncé à plusieurs sous-exigences à un même rang est scindé (4a/4b, 5a/5b, 6a/6b, 7a/7b, 11a/11b).
3. Listes à puces : une clause par puce ; la `quote` est la puce ; l'intervalle `lines` couvre la puce, plus la ligne de tête quand la condition y figure (causes de rollback de §11.3 : `lines` part de 1636 pour garder « avant la signature du commit »).
4. Tableaux : une clause par ligne normative. Après la revue B04a (M6), `format` et `parameter` sont `is` partout, y compris les lignes de la colonne « Contrainte » du tableau d'invitation (§15.2), sauf quand la ligne prescrit un comportement : elle est alors `requirement` / `must` (la ligne « retrait ferme » du §12.3, les calendriers et bornes de tentatives C-11.4-07, C-12.2-21, C-12.3-40, C-12.5-17, C-12.5-22, C-13-86, `allow_readmission` C-15.2-25). Les cinq lignes du tableau d'états de §11.1 sont des clauses `state` / `is`.
5. Aucun compte ajouté par l'index dans un `summary` (« les huit étapes », « cinq priorités » retirés après auto-contrôle) ; les nombres des `summary` figurent dans les lignes citées, sauf les rangs (« rang 3 ») et « précède / après » qui sont du fait de l'index.
6. Cas de modalité limites, tranchés vers la modalité la plus faible avec `note` : « Cette solution n'existe pas » (C-11.5-14, `is`), « conçu pour » (C-11.5-23, C-11.5-24, `is`), « Il n'existe plus de pré-admission » (C-15.2-89, `is`), « est l'inverse exact de la v4 » (`rationale-only`). Retenus `must` / `must-not` comme indicatifs à valeur normative : C-11.2-26 (« le client renégociera »), C-12.1-03 et C-12.1-07 (fermeture sans effet, « disparaît »). Les `security-claim` sont tous en `is` (contrôlé par le script).
7. Les clauses `state` de la table du §11.5 sont des constats d'état (`is`), pas des exigences ; la perte du commit est traitée par C-11.5-11, -17, -18.
8. Renvois entre clauses : les ids cités en `note` sont ceux de `clauses-01-10.yaml` (`C-01` à `C-10`) et de ce fichier ; ils ont été revérifiés mécaniquement après la dernière insertion (aucun id inexistant).

## 2. Statistiques (sortie du script pour `clauses-11-15.yaml`, telle quelle)

```text
clauses: 647
by section: 11=3, 11.1=49, 11.2=34, 11.3=14, 11.4=10, 11.5=30, 12.1=31, 12.2=46, 12.3=102, 12.4=32, 12.5=33, 13=95, 14=25, 15.1=13, 15.2=89, 15.3=23, 15.4=18
by kind: assumption=12, definition=61, error=32, format=33, ordering=91, parameter=14, prohibition=61, rationale-only=44, requirement=211, security-claim=31, state=57
quotes under 30 chars (entire short line): 11
scope lines 1509-2621: non-blank covered 848/904 = 93.8%
uncovered ranges over 25 lines: none
WARN C-15.2-10: no significant summary word found in lines 2423-2423
warnings: 1
errors: 0
```

Avertissement C-15.2-10 : faux positif. La ligne 2423 du contrat est la chaîne `A --> B --> C --> D --> E --> F --> G --> H --> I` du diagramme ; elle ne contient aucun mot de cinq lettres. La clause consigne l'ordre A à I.
Le répertoire entier (`check_index.py` sans argument) donne 1182 clauses, 0 erreur, 2 avertissements (C-10.1-01, faux positif déjà documenté par `README.md` §8, et C-15.2-10).

## 3. Lignes sans clause et justification

Aucune plage de plus de 25 lignes n'est non couverte. 56 lignes non vides sont non couvertes, toutes sans contenu normatif propre :

- titres de section et de sous-section : 1509, 1519, 1584, 1634, 1653, 1666, 1713, 1741, 1743, 1767, 1810, 1869, 1938, 2002, 2040, 2047, 2098, 2120, 2177, 2220, 2236, 2247, 2276, 2286, 2298, 2322, 2335, 2340, 2350, 2364, 2379, 2386, 2388, 2409, 2532, 2602 ;
- en-têtes et séparateurs de tableaux : 1542-1543, 1675-1676, 1781-1782, 1822-1823, 1875-1876, 2431-2432 ;
- balises de blocs de code et de diagramme : 2316, 2411, 2412 (`flowchart TD`), 2424, 2480, 2493 ;
- amorces sans énoncé propre : 1673 (« État immédiatement après la perte : », les quatre lignes du tableau suivant sont couvertes), 1944-1945 (« seconde impose une règle que la simple pose du nouveau slot ne suffit pas à satisfaire », annonce la règle de 1970-1976, couverte).

Les blocs de code et diagrammes sont couverts par des clauses de format ou d'ordre : le diagramme de §13 (C-13-01 à -04), le diagramme d'enrôlement (C-15.2-01 à -10), les formules `Z` / `wireguard_proof` (C-15.2-54, -55), les octets signés de l'invitation, de la demande et du document `.orion` (C-15.3-01, -02, -09), le profil temporaire de l'Étape 7 (C-13-80, -81). La couverture est au niveau de la ligne : elle est gonflée par les intervalles qui se chevauchent (réserve de la revue B03), et ne dit rien de l'exhaustivité des énoncés d'une ligne dense.

## 4. Ambiguïtés, valeurs divergentes et tensions (sans arbitrage)

Matière pour AUD-04/05. Les ids renvoient à `clauses-11-15.yaml` (`C-11` à `C-15`) ou à `clauses-01-10.yaml` (`C-01` à `C-10`).

**Délais et tentatives**

1. Intervalle entre renégociations après désynchronisation : « deux secondes entre les tentatives » (C-11.4-07, l. 1660-1661) face à « onze secondes » (C-12.5-22, l. 2159-2162) et à un repos de dix secondes après rollback (C-11.3-14, l. 1649-1651 ; C-04.5-15 ; C-04.5-37). C-12.5-21 (l. 2158-2159) dit « l'espacement n'est pas celui de deux secondes que cette section nommait à l'origine » alors que les deux secondes figurent en §11.4, non en §12.5 : le contrat porte donc deux valeurs. À deux secondes, une reprise tombe dans le repos de dix secondes, qui est « refusée par construction » (C-12.5-24) : le code de refus, le comptage de la tentative refusée et l'effet sur le budget ne sont pas dits (C-13-46 : « période de repos » au rang 11b de l'Étape 4).
2. Nombre de tentatives : « trois négociations complètes » (C-11.4-06) puis « trois échecs » (C-11.4-09) ; « trois tentatives » (C-12.5-17, C-12.5-18 ; C-02.2-02) ; mais après rollback ou délai dépassé d'un renouvellement, Orion retente à 1, 2, 4, 8 puis 15 minutes, « jusqu'à 100 % de la limite » (C-12.3-40, -41), sans nombre de tentatives ; C-07.6-14 dit seulement « retenté dans le tunnel ». « Trois » : au total ou après l'échec initial (C-11.4-06) ? « Chaque tentative est elle-même la boucle bornée de la négociation » (C-12.5-22) laisse le décompte interne/externe ambigu ; « le budget » (C-12.5-25, -26) n'est pas défini ; l'issue de repli est dite « unique » (C-12.3-93) alors que le chemin de reconnexion existant (C-12.3-81) et le calendrier C-12.3-40 coexistent.
3. « Quelques secondes » (C-11.5-13, l. 1690-1691 ; C-12.3-94, l. 2029-2030) non bornés, alors que la renégociation de §11.5 attend d'abord l'épuisement du délai de confirmation (45 s, C-04.5-12 ; C-11.5-11 : « épuise le délai », non nommé) ; « moins de trois minutes » pour un redémarrage de gateway (C-12.5-15) n'est pas borné formellement (150 s, repos, durée de négociation). Micro-coupure : « typiquement moins d'une seconde » (C-12.3-69), critère « < 1 seconde » (C-12.3-88), « quelques dizaines de millisecondes » pour la fenêtre de désaccord (l. 1950-1951), « environ une toutes les 11 minutes » à 1 Gbit/s (C-12.3-73 : 80 Gio à 1 Gbit/s valent 10,7 à 11,5 minutes selon que le Gio vaut 10^9 ou 2^30 octets).
4. Valeurs numériques vérifiées exactes : 80 % de 24 h = 19 h 12 ; 24 h − 19 h 12 = 4 h 48 ; 80 % de 100 Gio = 80 Gio (C-12.3-07, -08) ; 45 s / 5 s = 9 tentatives (C-12.3-91) ; 19 h 12 donne 1,25 renouvellement par jour (C-12.3-72, « au moins une »). Approximatif : « huit fois plus longue » pour 300 s contre 35 s (C-12.4-25 : 8,57).
5. Seuils de vivacité : 150 s côté Orion (C-12.3-33 ; C-12.5-13), 150 s `HANDSHAKE_STALE_AFTER_SECS` côté gateway (C-12.4-19, -22), 300 s de récupération (C-12.4-04, -07, -23 ; C-12.2-15), 180 s d'abandon de session WireGuard (C-12.4-13 ; C-12.3-56), 120 s de rekey (C-12.3-11, -59 ; « environ deux minutes » C-12.1-20), 250 ms d'interrogation du backend par Orion (C-13-86, absente du tableau 4.5), période d'observation de 10 s (C-12.4-05) et instantané « vieux de dix secondes au plus » (C-12.4-10). Les valeurs 120, 180 et 5 s sont celles de WireGuard et ne sont pas fixées par le contrat (C-12.1-10, C-12.3-56, C-12.4-13). « Tunnel censé être monté » non défini (C-12.3-33) ; le déclencheur à 150 s n'exige un reçu de commit `ml_kem` qu'en §12.5 (C-12.5-27), pas en §12.3.
6. Horloges et point de départ : à 80 % du temps, Orion retient la plus proche des horloges monotone et murale (C-12.3-22) sans condition, alors que la combinaison n'est prescrite qu'en l'absence de la primitive monotone incluant la suspension (C-12.3-26). La durée est mesurée « depuis la pose du candidat » (C-12.3-23), le point de départ des octets est enregistré « au commit » (C-12.3-16), et l'échéance mémorisée est annulée par « le nouvel instant de pose » (C-11.1-42) ; `committed` porte « instant de pose » (C-11.1-22). Le volume implicitement relatif au point de départ (C-12.3-17), « la limite » de C-12.3-41 et l'« au-delà » de C-12.3-42 ne disent pas laquelle des deux limites vise la phrase. « Gio » non défini (C-12.3-05).

**Observation de handshake, commit et rollback**

7. Séquence « monotone » d'observations (§11.2, l. 1601-1606 ; C-11.2-12 à -17) : le contrôleur mémorise « la valeur brute » du dernier handshake (C-11.2-13) mais le commit exige « une séquence strictement supérieure » (C-11.2-15) à celle de quelle valeur ? La séquence est attribuée « chaque fois que le backend publie une nouvelle valeur non nulle » (C-11.2-14) : « nouvelle » = différente ou supérieure, « monotone » = croissante au sens large ou strict ? Une correction d'horloge peut rendre une valeur brute différente voire inférieure ; la revendication qu'elle « ne peut pas fabriquer une preuve » (C-11.2-17) suppose qu'une séquence n'est attribuée que pour un handshake réel, ce que le contrat n'énonce pas. L'Étape 6 mémorise « l'observation » (C-13-63) et l'Étape 8 parle de « la séquence mémorisée à l'étape 6 [...] dans le même délai » (C-13-89) ; « le délai » n'est pas nommé non plus en C-11.3-09. Un handshake commencé avant la pose et achevé après n'est pas traité (C-11.2-18). L'observation est « la même » des deux côtés dans le diagramme (C-13-04) mais propre à chaque backend en Étape 8.
8. Causes de rollback : « si, et seulement si » (C-11.3-01) face à l'échec de `sync_peers` (C-11.3-13, hors liste), à l'erreur de pose (`internal`, C-13-67), à l'échec de l'interrogation du backend (étape 3, C-11.2-04, non listé), à la génération non courante à l'étape 1 (rollback no-op, C-11.2-22, C-11.1-47) ; « avant la signature » face à « le commit ne peut pas être signé » (C-11.3-11) ; la fermeture de connexion est cause de rollback avant la signature (C-11.3-04, C-12.2-32) mais « toute libération ou rollback de PSK déclenché par une fermeture de connexion » disparaît (C-12.1-07, l. 1756). Un échec de l'étape 6 (`sync_peers`, destruction) n'est pas traité (C-11.2-24). La destruction des données de restauration est « au moment où le commit est signé » (C-11.1-49) mais listée après la signature (C-11.2-08).
9. Acteur de la fermeture QUIC : étape 8 de §11.2 = la gateway, après la fin d'écriture du flux (C-11.2-11) ; Orion « ferme explicitement » après vérification du commit (C-12.1-01, C-13-95, C-07.4-03, C-01-25) ; la gateway libère les ressources et le permis (C-12.1-02 ; C-04.5-34). « Cette fermeture n'a aucun effet sur le slot » (C-12.1-03) ne vaut que d'après le commit.
10. « Le timeout QUIC n'existe plus et ne doit être remplacé par aucun équivalent » (C-12.2-39, -40) face à l'idle timeout de 50 s (C-04.5-14), aux délais de 10, 5, 15, 45 s (C-04.5-09 à -12) et au délai de confirmation qui déclenche un rollback (C-11.3-05) : la portée de « timeout QUIC » (liveness seulement ?) n'est pas définie ; le « silence d'une connexion de contrôle » n'est « plus jamais interprété » (C-12.2-39) alors que le délai de confirmation expiré l'est.
11. Plancher : « Un commit réussi élève le plancher » (C-14-07, l. 2356) face à une élévation à l'étape 4, avant la signature (C-11.2-05, -06), maintenue même si le client ne reçoit jamais le commit (C-11.5-05) ; « plus fort » que quoi (C-11.2-05) ; la persistance a-t-elle lieu sans élévation (C-11.2-06) ; « synchronisation disque » non défini ; où le plancher est « persisté » (C-11.2-06, -28) alors que le redémarrage « supprime l'état runtime plus fort » (C-14-12) et qu'ETAT-08 suppose un plancher durable conservé ; l'abaissement exige une édition de `network.toml` et un redémarrage (C-14-11) mais est présenté comme intention de conception (C-11.5-24). La gateway refuse « toute connexion suivante » avec `rejected` (C-11.5-21) : de ce pair seulement ? et sous quelle condition formelle (C-14-04) ?
12. Génération épuisée (§11.1, C-11.1-07 à -13, -24) : « erreur ferme » sans code ni effet (C-11.1-03, -10) ; `revoked` « terminal jusqu'à une nouvelle admission locale » (C-11.1-24) mais compteur à la valeur maximale sans réutilisation par une réadmission (C-11.1-12) : l'issue d'une réadmission est indéfinie ; « baseline de l'ancienne admission » (C-11.1-16) et « cache PSK runtime » (C-11.1-14) non définis ; l'incrément avant toute mutation (C-11.1-02) est exclu pour l'étape 6 (C-11.2-09) et impossible à l'épuisement (C-11.1-07).
13. Priorités de §11.1 (C-11.1-33 à -47) : « priorité » non défini (rang d'arbitrage ou numérotation ?), la cinquième est une garde ; « seule la garde de rollback peut restaurer » (C-11.1-38) face à la priorité 1 (détruit sans restaurer) et à la priorité 3 ; comportement d'un `release` en `empty` ou `revoked` non dit (C-11.1-40) ; « installation » (C-11.1-26) et « réservation » (C-11.1-17) distinguent deux moments, l'état `preparing` n'est rattaché à aucun ; « délai » et « événement différé » de l'état `preparing` non nommés (C-11.1-23) ; « la preuve » (C-11.1-42) non définie. Le tableau ne liste aucune transition : elles sont portées par C-11.1-26, C-11.2-09, les priorités et C-11.3-12.
14. Sérialiseur : « toutes les opérations qui peuvent modifier le pair » (C-11.1-29) et « toutes les causes du tableau » (C-12.2-45) incluent le redémarrage (C-12.2-17), qui vide l'état runtime lui-même ; les effets côté Orion ne passent par aucun sérialiseur décrit.

**Numérotations et ordres**

15. Trois numérotations d'étapes : liste de §1 en neuf étapes (C-01-22 : préparer le slot gateway = 4, répondre = 5, pose Orion = 6, preuve = 7, confirmer/committer = 8, fermer = 9) ; §13, §12.3 et §11.5 (pose gateway à l'étape 6, réponse et pose Orion à l'étape 7, preuve à l'étape 8, commit et fermeture à l'étape 9 : C-13-63, -69, -85, -94 ; C-12.3-50, -51, -57 ; C-11.5-03) ; et les huit opérations de commit de §11.2 (C-11.2-02 à -11). « Étape 7 » désigne donc la preuve (§1), la pose Orion (§13, §11.5) ou l'envoi du commit (§11.2).
16. Ordre des contrôles de la requête : le diagramme met « challenge consommé » en premier (C-13-02), C-01-22 place la consommation à l'étape 3, §6.1 la fait coïncider avec la décision (C-06.1-12 à -14), alors que l'Étape 4 la met en dernier (rang 12, C-13-47), après la signature (rang 9, C-13-43), et vérifie seulement « non consommé » au rang 3 (C-13-37). La durée absolue de 90 s est au rang 8 d'une liste « dans cet ordre » (C-13-22) alors qu'elle court dès l'ouverture (C-04.5-13, C-04.5-35).
17. Code d'erreur de l'Étape 4 : « tout échec produit un unique `rejected` » (C-13-51) face à `protocol` pour trame, encodage ou version invalides (C-05.3-03 ; rang 1 de l'Étape 4, C-13-34) et au `rejected` pour représentation non canonique (C-04.2-16) ; `internal` pour l'erreur de pose (C-13-67 ; C-05.3-04) ; aucun code nommé pour un dépassement de limite de l'Étape 2 ni pour une reprise pendant le repos (C-13-14 à -22, -46 ; C-12.5-24).
18. « La confirmation n'est autorisée que si sa séquence a progressé » (C-13-87) et « Helios ne poursuit le commit que si la séquence mémorisée à l'étape 6 a progressé » (C-13-89) : même exigence côté Orion et côté gateway, avec la nuance du point 7. Une identité TLS/ML-DSA privée de la clé WireGuard « peut encore provoquer une pose candidate » (C-13-92) : l'effet sur un slot `committed` existant (le candidat devient propriétaire logique, C-11.1-26 ; le précédent est conservé pour rollback) n'est pas dit ; voir C-04.5-44.

**Cycle de vie du PSK, renouvellement, récupération**

19. Causes de retrait du PSK : « il est retiré dans les cas suivants, et seulement ceux-là » (C-12.2-11 ; six lignes C-12.2-12 à -17) face aux cinq causes de C-01-28 (sans redémarrage), à C-07.5-42 (sans redémarrage), au rollback d'un candidat (C-11.3), à l'effacement local d'Orion à la déconnexion « dans tous les cas » (C-07.5-31), à la désinstallation de profil (C-12.2-23 à -27) ; « l'échéance est le seul retrait de PSK que le client ne demande pas » (C-12.3-100, l. 2037-2038) alors que le vieillissement, la révocation et le redémarrage sont aussi sans demande du client (C-12.2-14, -15, -17). L'effet côté Orion est « — » pour la révocation et le vieillissement (C-12.2-14, -15) et « PSK conservé » pour le redémarrage (C-12.2-17, C-12.5-08) : Orion détient un PSK que la gateway n'a plus.
20. PSK statique : « n'expire pas » (C-12.2-03) ; la durée de 24 h et le plafond de 100 Gio sont présentés comme ceux d'un PSK `ml_kem` (C-12.3-04, -05) mais « à 24 heures depuis la pose [...] la gateway vide le slot » (C-12.3-97) ne nomme pas le mode. Le tableau 4.5 n'est pas limité à `ml_kem` pour le retrait ferme (C-04.5-19).
21. `release` et déconnexion : « sur l'API interne » (C-12.2-18) face au `release` « dans le tunnel » (§7.5 ; C-07.5-07 : adresse issue de `heliosd_url`) ; « aucun `release` n'est envoyé sans commit vérifié et sans tunnel établi » (C-12.2-33) est ambigu (un des deux manque, ou les deux) ; la désinstallation « fait de même » (C-12.2-23) sans répéter « en `ml_kem` » ; la borne de deux secondes (C-12.2-21) reprend celle de C-07.5-29 ; « gagne la course » (C-12.2-34) non défini.
22. Keep-alive : « des deux côtés : 25 secondes, posé par la gateway » (C-04.5-22) face à C-12.1-16/-17 (côté Orion : valeur du profil, « inchangé depuis la v4 ») ; un `0` explicite est un refus (C-12.1-27) ; le démarrage échoue (C-12.1-29, C-12.4-18) mais le résultat d'une relecture à chaud n'est pas dit (comparer C-09.1-03) ; « chemin supporté » (C-12.4-17) non défini ; « environ toutes les deux minutes » (C-12.1-20) emprunte le rekey de 120 s de WireGuard.
23. « C'est la seule différence de procédure entre une première connexion et un renouvellement » (C-12.3-67, l. 1975-1976) face à §7.6 : transport dans le tunnel, socket liée à la VIP, validation de l'hôte `heliosd_url`, classement tunnel, plancher (C-07.6-02 à -12, -22, -23). Le renouvellement « se négocie dans le tunnel » (C-12.3-37).
24. Récupération (§12.4) : « à 300 secondes, la gateway ne détruit jamais quelque chose qui fonctionnait encore » (C-12.4-14) dépend du keep-alive persistant (C-12.4-15 à -18) et d'un abandon à 180 s qui n'est pas fixé par le contrat (C-12.4-13) ; « kill-switch » non défini (C-12.4-20) ; l'attaquant qui a volé la clé WireGuard dispose de « cinq minutes » (C-12.4-29) alors que le slot est aussi borné par 24 h ; `helios peer remove` « coupe au handshake suivant » (C-12.4-32), délai non borné ; « le silence se compte au plus tôt depuis le commit » (C-12.4-09) : aucune règle pour le silence compté depuis un autre instant.
25. Critère d'acceptation du renouvellement (C-12.3-84 à -90) : jamais mesuré (« rien n'est mesuré à ce jour »), « chemin sain » non défini, mesure renvoyée à §20.2 et §20.0 (C-12.3-85, -86) ; si le critère n'est pas tenu, « la politique est rouverte » (C-12.3-92) sans acteur nommé ; l'issue de repli unique (C-12.3-93) suppose Orion qui planifie à 80 % (C-12.3-07).
26. Redémarrage (§12.5) : « renégocie [...] reçu de commit » (C-12.5-27) face à « le reçu précédent reste détenu jusqu'au commit de son remplaçant » (C-12.5-30 à -33) et à C-12.2-33 ; « cette renégociation reste bornée » (C-12.5-17) alors que C-12.3-33 la présente comme un déclencheur sans borne ; le journal client nomme « handshake vieilli » (C-12.5-16).

**Enrôlement (§15)**

27. Valeurs de format : `format_version` vaut 1 pour l'invitation (C-15.2-15) et 5 pour le document `.orion` (C-15.3-11) ; la valeur de la demande n'est pas donnée (C-15.3-02) ; les valeurs de `minimum_mode:u8` et `allow_readmission:u8` ne sont pas données (C-15.3-01 ; comparer `mode_security_level` 0x01/0x02, C-10.2-06) ; la fenêtre de l'invitation est « positive de 24 heures au plus » (C-15.2-23) sans unité ni tolérance d'horloge (les 300 s de tolérance sont hors périmètre, README B03 §5) ; l'horodatage de la demande est « compris dans la fenêtre de l'invitation » (C-15.2-49) sans référence d'horloge (README B03 §4 point 32). La clé publique TLS de la demande (C-15.2-45) n'est pas un champ des octets auto-signés (C-15.3-02), seule la CSR l'est.
28. Registre des invitations : la clé est détruite « à la consommation, à la révocation ou à l'expiration » (C-15.2-31) mais l'expiration n'est traitée qu'à la première commande suivante qui ouvre le registre (C-15.2-33) ; « chaque fiche » (C-15.2-34) : toutes ou celles qui expirent ; « synchronise » (C-15.2-70, -71) non défini ; invitation `consumed` avant d'émettre un certificat (C-15.2-69, -70) : le diagramme place la consommation en E, avant F, mais l'admission (G) vient avant l'écriture du `.orion` (H) alors que « Accepter une demande… » imprime la ligne d'admission (C-15.2-75).
29. Contrôles : le résultat X25519 nul est refusé par Orion (C-15.2-57) mais le contrat ne le dit pas pour le recalcul de l'opérateur (C-15.2-58 à -60 ; ENR-03) ; « politique » (C-15.2-68) et « clé retirée par `peer remove` » (C-15.2-74, laquelle des trois clés ?) non définis ; sans correspondance le brouillon s'affiche (C-15.2-85, l. 2526-2528) alors que la signature opérateur doit être vérifiée « avant d'afficher le profil » (C-15.3-15, l. 2587) ; la liste de contenu du `.orion` est partielle (C-15.2-78 face à C-15.3-11 : `operator_ca_fingerprint`, `issued_at_unix`, `request_fingerprint`).
30. Signature du document `.orion` : calculée sur la forme JCS de RFC 8785 (C-15.3-08, -09), alors que C-08-09 impose une sérialisation binaire dédiée et C-08-32 que le JSON ne sert jamais de message signé ; le préfixe `len(jcs_document):u32` est lui binaire. Les trois domaines de §15.3 sont les `ctx` de la table de §8 (C-15.3-01, -02, -09 = C-08-18 à -20 ; C-08-21) : le domaine HMAC « helios-key-negotiation-wireguard-pop-v5 » (C-15.2-55) n'est pas dans cette table (ce n'est pas un contexte ML-DSA). NFC de `requested_name` (C-15.3-03) à comparer à C-08-27.
31. Rotation et ancre : « génération consécutive » et « transition valide » (C-15.3-18, -19), `ROTATION-CERTIFICATS.md` non lu ; l'identité n'est chargée qu'au démarrage (C-15.4-14), la rotation exige un redémarrage (C-15.4-15) ; époque 1 à l'enrôlement (C-15.2-26, -27 ; C-15.4-11) face à C-03.4-19 et C-03.4-20 (au plus une leaf active et une suivante) ; une CA fournie seulement par le document n'est jamais une ancre (C-15.3-14).
32. Gateway : « scelle les deux clés privées au TPM » (C-15.4-03) : comportement sans TPM non dit ; « les deux credentials de `CampaignScope::GatewayBootstrap` » (C-15.4-07) non définis ; « avant qu'Astra possède un registre ou un canal en ligne » (C-15.4-13).
33. Admission et plancher : « toute nouvelle admission reçoit `ml_kem` » (C-14-23), `minimum_mode = ml_kem` de l'invitation (C-15.2-24), refus d'une admission sans certificat PQ (C-14-25, §19 non résolu) ; création d'un profil `classic` vers le même endpoint (C-14-19 à -22) face à C-01-19, C-01-31 et aux refus de C-14-15 à -17.

**Ajouts après la revue B04a**

36. Ordre démontage de l'adaptateur / zéroïsation locale à la déconnexion : §12.2 (l. 1831-1832) dit que le `release` part « avant le démontage de l'adaptateur, puis la zéroïsation locale » (C-12.2-19, C-12.2-20 ; la zéroïsation vient après le `release`, sans rang explicite face au démontage) ; §7.5 (l. 1128-1129, C-07.5-31) dit qu'Orion attend le `release`, journalise, « puis zéroïse sa copie et démonte l'adaptateur » (zéroïsation, puis démontage). L'ordre entre démontage et zéroïsation n'est établi par aucun des deux textes ; la désinstallation « fait de même » (C-12.2-23).
37. « Il n'existe aucun rollback après son émission » (l. 1516-1517, C-11-03) : « émission » du commit = signature (étape 5, C-11.2-07, l. 1595 « point de non-retour »), envoi (étape 7, C-11.2-10, l. 1598) ou fin d'écriture du flux (étape 8) ? Le contrat dit aussi les données de restauration détruites « au moment où le commit est signé » (C-11.1-49, l. 1581) et traite l'échec « après la signature réussie de l'étape 5 » (C-11.2-24) ; un échec entre la signature et l'envoi n'est pas reparti entre « rollback interdit » et « jamais retomber sur le slot ».
38. « Il n'y a jamais deux PSK valides simultanément pour un même pair » (C-12.2-44, l. 1862-1863) face à la fenêtre de désaccord du renouvellement où les PSK des deux bouts diffèrent (C-12.3-52, l. 1949-1951) et à l'ancien PSK conservé en mémoire de transaction jusqu'à la signature (C-12.2-43) : « valide » (installé dans le slot ?) n'est pas défini.

**Reprise de points B03**

34. Point 21 de README B03 (reprises bornées à trois) : voir 1 et 2. Point 22 (seuils 150/300/180/120 s) : voir 5 ; le « cinq minutes » de C-02.2-03 est C-12.4-07 (300 s). Point 23 (attente `release` de deux secondes) : même valeur en C-12.2-21, mais l'attente n'est pas dans le tableau 4.5. Point 24 (80 % / 90 %, 24 h, 100 Gio) : C-12.3-04 à -10 ; le « 90 % historique » est C-12.3-10 ; « Gio » reste non défini. Point 28 (ctx d'enrôlement) : résolu comme au point 30. Point 29 (ancre de confiance du profil) : C-15.2-41, -42, C-15.3-13, -14 ; la rotation reste dans `ROTATION-CERTIFICATS.md` (non lu).
35. Point 8 de README B03 (reseed avant clé privée, §4.3) : sans lien avec §11 à §15 ; l'enrôlement génère des clés sur le poste client (C-15.1-09, C-15.2-03) et une clé X25519 éphémère (C-15.2-52) sans énoncer d'exigence d'aléa ni de reseed pour elles (comparer CLE-04, CLE-06, C-04.3-23 à -39).

## 5. Résolution des renvois vers §11 à §15 laissés ouverts par la première moitié (README.md §6)

| Ligne et clause source | Renvoi | Clauses cibles (B04a) |
| --- | --- | --- |
| l. 433, C-02.2-02 | §12.5 | C-12.5-17, C-12.5-18 (trois tentatives, puis erreur), C-12.5-21 à -26 (espacement de onze secondes, budget) ; tension avec C-11.4-06, -07 et C-12.3-40 (points 1 et 2) |
| l. 437, C-02.2-03 | §12.4 | C-12.4-04, C-12.4-07 (300 s, « cinq minutes »), C-12.4-01 à -03 |
| l. 753, C-04.5-17 (et C-04.5-16 à -19) | §12.3 | C-12.3-04 à -10 (paramètres), C-12.3-16 à -26 (point de départ, horloges), C-12.3-97 à -102 |
| l. 775, C-04.5-30 (la l. 775 est hors de `lines` [771, 774] de cette clause de B03 : à corriger en première moitié, non imputable à B04a) | §12.4 | C-12.4-19 à -24 (`HANDSHAKE_STALE_AFTER_SECS` 150 s, second seuil à 300 s), C-12.4-09 |
| l. 1087, C-07.5-09, C-07.5-10 | §12.4 | C-12.4-03, C-12.4-06 à -09 (récupération), C-12.2-15 |
| l. 1123, C-07.5-25 | §11.1 | C-11.1-29, C-11.1-31, C-11.1-32 (sérialiseur), C-11.1-36 à -40 (priorité 2 : `release`) |
| l. 1148, C-07.5-42 | §12.4 | C-12.4-07, C-12.2-11 à -17 (causes de retrait), C-12.3-100 (point 19) |
| l. 1174, C-07.6-11, C-07.6-12 | §14 | C-14-04, C-14-05 (refus `rejected` sous le plancher, avant la pose), C-13-40 (contrôle 6 de l'Étape 4), C-14-07 à -12 |
| l. 1185, C-07.6-17 | §11 | C-11.1-17 à -19 (réservation, relecture du plancher), C-11.1-26 à -28 (`preparing`), C-11.2-02 à -11 (commit), C-11.3-01 à -14 (rollback) |
| l. 1187, C-07.6-18 et C-07.6-21 | §12.3 | C-12.3-68 à -73 (micro-coupure), C-12.3-61 à -63 (handshake forcé) ; la fermeture du renouvellement : C-12.1-01, C-13-95 |
| Renvois indirects « états, rollback, point de non-retour » (§11, 7.4, 7.5) | §11 | C-11-02, C-11-03 (point de non-retour) ; C-11.1-* (états), C-11.2-07 (signature), C-11.3-* (rollback), C-11.4-* (désynchronisation), C-11.5-* (perte du commit) |
| « vieillissement, récupération, redémarrage » | §12 | C-12.4-*, C-12.5-*, C-12.2-17 |
| « plancher » | §14 | C-14-01 à -12 (gateway), C-14-13 à -22 (Orion), C-14-23 à -25 (admission) |
| « enrôlement », « ctx de §8 » | §15 | C-15.3-01, -02, -09 (domaines = C-08-18 à -20) ; C-15.1-* à C-15.4-* |
| Lien C-01-22 (ordre du protocole, neuf étapes) | §11.2, §13 | voir le point 15 (trois numérotations) |
| Lien C-01-28, C-07.5-42 (causes de retrait) | §12.2 | C-12.2-11 à -17 (point 19) |

## 6. Renvois vers §16 à §22 rencontrés et non résolus

- l. 2006 (C-12.3-85) : §20.2 (essai V1 « renouvellement à chaud », machines cibles) ; l. 2009 (C-12.3-86) : §20.0 (essais bloquants) ; l. 2384 (C-14-25) : §19 (fin des chemins hérités). Ils s'ajoutent à ceux de `README.md` §6 non résolus (§18, §19, §20.2, §16 de C-03.4-38, C-04.4-03, C-07.6-20, C-09.2-09).
- Renvois indirects sans symbole `§` : le rôle de l'horodatage (§17.2) n'est pas cité en §11 à §15 ; les propriétés de confidentialité (CLE-02, CLE-05) s'appuient sur §16 et §17 non lus.
- Renvois hors contrat : `ROTATION-CERTIFICATS.md` (l. 2592, 2619), `TESTING.md` (l. 2007), `NetworkConfig::adopt_runtime_secrets_from` et autres symboles de code (non vérifiés).

## 7. Auto-contrôle (réellement exécuté)

Scripts jetables : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/aud-01-b04a/` (`gen.py` : générateur et vérification des ancres ; `show.py` : affiche une clause avec les lignes du contrat ; `lint.py`, `suggest.py` : jetons et mots du `summary` absents de la `quote` ; `patch.py` ; `xrefs.txt`).

- Tirage : `random.seed(4011); random.sample(ids, 60)` sur les 646 clauses alors indexées ; ces 60 plus toutes les 48 clauses de §11.2 (34) et §11.3 (14), moins 5 doublons : 103 clauses distinctes relues en rouvrant le contrat aux lignes citées.
- Défauts trouvés dans ces 103 clauses : 22 clauses défectueuses (21 %), toutes corrigées. Détail : C-11.2-04, -05, -06, -09 (citation sur une ligne qui ne porte pas l'énoncé du résumé) ; C-11.2-24 (« précédent » ajouté à « retombe sur le slot ») ; C-11.2-33 (glose « trop haut / manquant » infidèle) ; C-11.2-01, C-11.3-01 (compte « huit » ajouté ; « La gateway » pour « Helios ») ; C-11.3-02 à -11 (condition « avant la signature » absente de l'intervalle et du résumé) ; C-12.2-32 (intervalle trop large) ; C-15.2-49 (intervalle de 11 lignes) ; C-13-90 et C-13-93 (citation hors de la ligne qui porte l'énoncé). Aucune omission, aucune modalité inversée ni aucune valeur numérique fausse dans ces 103 clauses.
- Contrôles étendus aux 647 clauses après ce constat : (a) pour chaque clause à intervalle de plusieurs lignes, ligne la plus proche du résumé : 57 citations déplacées vers la ligne qui porte l'énoncé (dont quelques-unes déjà comptées ci-dessus) ; (b) mots-nombres et chiffres du résumé absents des lignes : une dizaine d'intervalles resserrés ou étendus, un quantificateur modifié (C-12.5-26, « seul fait »), une glose ajoutée (C-12.2-28), des comptes retirés (« huit », « cinq », « neuf », « douze ») ; (c) trois trous de couverture comblés (ligne 2229, chaîne A à I du diagramme l. 2423, ligne de tête de la liste de la demande d'enrôlement l. 2465) ; (d) ids de renvoi : 23 marqueurs provisoires remplacés, une douzaine de renvois à un mauvais id (supposé avant la numérotation finale) corrigés ; plus aucun renvoi vers un id inexistant.
- Les 544 autres clauses n'ont pas été relues une à une contre le contrat après les contrôles mécaniques.

## 8. Ce qui n'a pas été fait

- Pas de lecture de §16 à §22 ni des lignes 1 à 337 (B04b), de `ROTATION-CERTIFICATS.md`, `TESTING.md`, des ADR ni du code Rust ; les renvois vers ces cibles ne sont pas résolus (§6).
- Pas de revue indépendante. Rattachements `obligations` : propositions ; chaque obligation du catalogue dont la colonne « Contrat » touche §11 à §15 est rattachée à au moins une clause (contrôle exécuté), mais les rattachements n'ont pas été validés ; les `HYP-*` et `MEN-*` ne sont pas rattachés.
- Les revendications de sécurité de §12.4 et de §15 (« ne détruit jamais », « n'admet rien », « aucune clé ne voyage ») sont consignées, non évaluées.
- `check_index.py` n'a pas été modifié : le contrôle d'ordre porte sur les débuts de lignes, les citations sont littérales ; il ne détecte ni un résumé qui change une borne ou un quantificateur ni un intervalle trop large (limites déjà relevées par la revue B03).
- Pas de push, pas de build, pas d'outil de preuve.

## 9. Corrections après revue B04a (REVIEW-B04a.md, « accepté sous corrections listées »)

Aucun id n'est renuméroté, aucune clause n'est ajoutée (aucune scission n'était nécessaire). 114 entrées modifiées sur 647. Sortie du script : 647 clauses, 0 erreur, 1 avertissement (C-15.2-10, faux positif) sur le fichier ; 1182 clauses, 0 erreur, 2 avertissements sur le répertoire. Les entrées sont triées par début de ligne : quelques ids sont donc hors ordre dans le fichier (même convention que la première moitié).

**Constats à corriger (A1 à A7)**

| Constat | Action (ids touchés) |
| --- | --- |
| A1 ordre démontage / zéroïsation | C-12.2-19 (release avant démontage) et C-12.2-20 (zéroïsation « après le `release` ») reformulés, `note` croisée avec C-07.5-31 (l. 1128-1129 : zéroïsation puis démontage) sans trancher ; ambiguïté au README §4 point 36 |
| A2 C-13-05 | résumé réduit à l'ordre porté par « puis » (socket après les quatre autres actions) ; « dans l'ordre » retiré ; note alignée ; obligation OBS-03 retirée |
| A3 rangs intra-liste | C-13-20/-21 (7a/7b) et C-13-45/-46 (11a/11b) : « même rang », aucun ordre entre conjoints ; C-11.2-05/-06 : « puis » rétabli (4a avant 4b, 4b après 4a) ; C-13-17/-18 (5a/5b) gardent leur ordre, porté par « puis » |
| A4 C-11.5-21 | « décide ensuite » et le plancher déjà élevé (C-11.5-20) rétablis dans le résumé ; `lines` [1715, 1719] ; note refaite |
| A5 C-11.5-14 | résumé refait depuis le texte (le contrat écarte la solution « commit_ack puis persistance à sa réception ») ; `lines` [1693, 1696] |
| A6 modalités | revue de toutes les 647 entrées selon README §1.5 : C-11.2-19, C-12.1-05, -06, -08, C-12.4-21, C-12.5-21, C-15.2-32 passent en `prohibition` / `must-not` (même liste que C-12.1-07) ; C-14-12 en `state` / `must` ; C-12.5-02 et -03 (description du redémarrage) en `definition` / `is` ; C-15.2-25 en `requirement` / `must` (« vrai seulement sur choix explicite ») ; voir M6 |
| A7 ambiguïtés manquantes | README §4 points 36 (ordre démontage / zéroïsation) et 37 (« émission » du commit) ; `note` de C-11-03 |

**Mineurs**

| Constat | Action (ids touchés) |
| --- | --- |
| M1 sujet hors `lines` (31 entrées) | `lines` élargis : C-11.1-35, -37, -38 ; C-12.2-09, -21, -22, -35, -36 ; C-12.3-03 ; C-12.5-03 ; C-13-82 ; C-14-22 ; C-15.1-03, -04, -05 ; C-15.2-29, -41, -79 à -82 ; C-15.3-06 à -09 ; C-15.4-03, -04, -05, -10, -17 ; C-15.1-09 : « ML-DSA-87 » retiré du résumé (absent des lignes) et déplacé en note ; C-15.2-29 : `lines` [2450, 2452] (le chemin se termine l. 2452) ; C-15.3-10 et -11 : « du `.orion` » retiré du résumé (sujet hors lignes), C-15.2-83 idem ; C-15.2-41 : « `CA-PQ` » retiré |
| M2 gloses | C-12.5-25 (« de tentatives » retiré), C-15.2-28 (« de leaf gateway » retiré ; `lines` [2446, 2448] pour « À l'enrôlement initial »), C-11.1-47 (parenthèse retirée, note), C-13-06 (« avant de négocier » retiré) |
| M3 | C-12.2-23 : `release` avant démontage, puis zéroïsation, repris (`lines` [1831, 1835]) |
| M4 | C-12.2-35, -36 : cadre « fermeture / déconnexion pendant `preparing` » rétabli (`lines` [1843, 1849]) |
| M5 | `actor: orion` pour C-15.2-75 à -77, avec note (Orion sur le poste opérateur) |
| M6 | `format` : 34 entrées passées de `must` à `is` (C-15.2-25 devenue `requirement` / `must`) ; `parameter` : 6 entrées (C-11.4-07, C-12.2-21, C-12.3-40, C-12.5-17, C-12.5-22, C-13-86) prescrivent un comportement et deviennent `requirement` / `must` ; règle consignée au §1.4. Couples (kind, modality) finaux : requirement/must 208, requirement/may 3, ordering/must 91, definition/is 61, prohibition/must-not 61, state/is 46, state/must 11, rationale-only/is 44, format/is 33, error/must 32, security-claim/is 31, parameter/is 14, assumption/is 12 |
| M7 | note de C-12.3-73 : 10,67 min (10^9) à 11,45 min (2^30), aligné sur le point 3 |
| M8 | C-12.4-19 : `lines` [2089, 2091] et résumé qui porte le « seuil de 300 secondes » |
| M9 | notes de C-15.2-12 et -13 (sujet « Il » : l'action ou l'invitation) |
| M10 | remarque ajoutée sous le tableau du §5 : l. 775 hors de `lines` [771, 774] de C-04.5-30, défaut de la première moitié |
| Obligations faibles | OBS-03 retiré de C-13-05, OBS-04 retiré de C-13-07 ; VIE-06 ajouté à C-12.1-17 et C-12.1-30 |

**Constats contestés** : aucun. Chaque constat a été vérifié contre le contrat (A1 l. 1831-1832 et 1128-1129 ; A2 l. 2211-2213 ; A3 l. 1593-1594, 2231, 2264 ; A4 l. 1715-1719 ; A5 l. 1693-1696 ; A7 l. 1516-1517, 1581, 1595, 1598). Deux nuances de forme : pour A2 le « puis » établit aussi que le socket vient après les quatre actions, donc la clause reste `ordering` avec ce seul rang ; pour A3 les listes de §11.3 et de 12.3 n'ont pas de sous-rang (non concernées).

**Relecture de §12.3 (102 entrées) et de §15.2 (89 entrées)**, une par une contre les lignes citées (avec les trois lignes précédentes quand le sujet était en amont) : 191 entrées relues.
- Omission d'exigence : 0. Ancre fausse : 0. Valeur numérique fausse : 0. Modalité inversée : 0.
- Défauts trouvés en dehors de la liste du relecteur : 12 entrées. Résumé avec glose ou paraphrase qui change la portée : 5 (C-12.3-59 « rien ne provoque » pour « aucune raison qu'un handshake survienne » ; C-12.3-95 parenthèse « l'observation de handshake » ; C-15.2-56 « cette opération » glosée sans le dire ; C-15.2-83 « du .orion » ; C-15.2-41 « `CA-PQ` ») ; condition non écrite (C-15.2-72 « ultérieur », note ajoutée) : 1 ; intervalle `lines` trop large ou débordant l'énoncé : 6 (C-12.3-85, -97, -98, -99 ; C-15.2-32, -33).
- Défauts déjà listés par le relecteur et confirmés dans ces deux sections : sujet hors `lines` 11 (C-12.3-03 ; C-15.2-29, -41, -79 à -82) ; modalité : 38 `format` / `parameter` en `must` (M6) dont C-12.3-40, C-15.2-25 requalifiée, C-15.2-32 (A6) ; acteur 3 (M5) ; glose 1 (C-15.2-28) ; note 1 (C-12.3-73) ; sujet ambigu 2 (C-15.2-12, -13).
- Intervalles volontairement larges conservés : C-12.3-87 à -90 (le critère « Sur un chemin sain » l. 2012 et la ligne du tableau) et C-12.3-29 à -32 (ligne de tête + puce), C-15.2-01 à -10 (une ligne du diagramme chacune).
