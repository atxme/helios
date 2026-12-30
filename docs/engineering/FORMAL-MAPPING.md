# FORMAL-MAPPING — Correspondance avec la vérification formelle

Statut : non normatif, **provisoire**, voir [README §1](README.md#1-statut). Ce
document prépare le raccordement de la campagne formelle à ce dossier. Il ne modifie
ni les modèles, ni les registres de la campagne, ni ses verdicts.

## 1. Lire ce document

**Une correspondance n'est pas une preuve.** « Complète » veut dire que les deux textes
demandent la même chose, pas que la propriété est démontrée.

| Statut | Sens |
| --- | --- |
| complète | les exigences citées couvrent toute l'obligation |
| partielle | une partie de l'obligation n'a pas d'exigence ; elle est nommée (aucune à ce jour) |
| divergence | les deux textes demandent des choses différentes |
| sans obligation | exigence hors du périmètre formel, ou que le catalogue ne couvre pas (§4) |

Les statuts viennent d'une seule lecture, texte contre texte, le 24 décembre 2026. La
campagne ne les a pas relus. Le préfixe `SRS-` est omis dans la colonne des exigences.

Révisions comparées :

| Source | Révision |
| --- | --- |
| ce dossier | `fc3a30a6` (Helios 6.8.21, Orion 7.8.15), complété par les ajouts de ce document |
| branche de la campagne, `docs/verification-formelle-v5` | `4dcd83f6` |
| catalogue des obligations, menaces et hypothèses | `fced071d`, 28 novembre 2026 |
| V5 lue par le catalogue et les audits | `fced071d` |
| V5 et ROTATION actuelles | identiques sur les deux branches |

V5 a beaucoup changé depuis `fced071d`. Un audit de la campagne se lit donc avec la
révision qu'il cite, jamais avec le texte actuel.

## 2. État de la campagne

| Élément | Nombre au 24 décembre 2026 |
| --- | --- |
| obligations du catalogue | 51 |
| obligations qui ont des propriétés écrites | 14 |
| propriétés écrites, toutes au verdict « ouverte » | 201 |
| propriétés établies ou contredites | 0 |
| résultats enregistrés | 6 : tous ouverts, faute de cible, et périmés depuis que le code a changé |

**Aucune exigence de ce dossier ne peut donc s'appuyer sur une preuve aujourd'hui.** La
méthode `P` reste réservée.

## 3. Des obligations aux exigences

Bilan : 49 complètes, 2 divergences, déjà tranchées.

Le guichet d'enrôlement (ADR-010) n'a pas encore d'obligation au catalogue. Deux
sont à y ajouter avant que la campagne n'écrive les propriétés d'enrôlement :
**ENR-09** (admission seulement sous la `CA-PQ` du domaine, pour cette gateway,
dans la fenêtre, une fois, jamais `admin` : ADM-045 à ADM-048) et **ENR-10**
(sans signature, aucun état changé ni admission révélée : ADM-045, ADM-051).

Le code d'appareil (ADR-011) n'a pas d'obligation non plus. Il amende ENR-01
sur son chemin : l'ancre vient d'un MAC sous un secret de 80 bits saisi par
l'utilisateur, et non d'une empreinte comparée (ADM-053 à ADM-055, ORI-030 à
ORI-032).
ENR-04 et ENR-05 s'étendent au contrôle fait par la gateway.

| Obligation | Correspondance | Exigences | Remarque |
| --- | --- | --- | --- |
| ENR-01 | complète | ADM-008, ADM-010, ADM-012 | dépend de SYRS-ENV-08 |
| ENR-02 | complète | ADM-003, ADM-008, ADM-013, ADM-026, ADM-027, ADM-035, ADM-036 | — |
| ENR-03 | complète | ADM-011, ADM-037 | — |
| ENR-04 | complète | ADM-009, ADM-028, ADM-029, ADM-038 | — |
| ENR-05 | complète | ADM-003, ADM-013, ADM-022 | — |
| ENR-06 | complète | ADM-012, ADM-026, ADM-030, PKI-014, PKI-034, ORI-010 | — |
| ENR-07 | complète | ADM-007, ADM-025, PKI-001, SEC-009 | — |
| ENR-08 | complète | PKI-018, PKI-026, PKI-055 | ECA-27 |
| IDE-01 | complète | NEG-002, NEG-024, NEG-035, NEG-037, NEG-039 | — |
| IDE-02 | complète | NEG-006, ADM-001, ADM-002, ADM-023, ADM-039 | — |
| IDE-03 | complète | NEG-023, NEG-035, PKI-006, PKI-007, PKI-010, PKI-017 | — |
| IDE-04 | complète | NEG-029, PKI-010, PKI-025, PKI-048, PKI-056, PKI-057 | — |
| FIL-01 | complète | NEG-007, NEG-012, NEG-018, NEG-026, NEG-028, NEG-029 | — |
| FIL-02 | complète | NEG-003, NEG-029, NEG-040 | — |
| FIL-03 | complète | NEG-007, NEG-022, NEG-034 | — |
| AUT-01 | complète | NEG-003, NEG-005, NEG-008, NEG-009, NEG-023, NEG-038, NEG-041 | — |
| AUT-02 | complète | NEG-003, PSK-002, PSK-009, NEG-042, NEG-043 | — |
| AUT-03 | complète | PSK-003, PSK-048, PSK-059 | — |
| FRA-01 | complète | NEG-004, NEG-016, NEG-020, NEG-027 | — |
| FRA-02 | complète | NEG-004, NEG-005, NEG-021 | — |
| FRA-03 | complète | NEG-003, NEG-041 à NEG-043 | — |
| FRA-04 | complète | NEG-004, NEG-011 | — |
| CLE-01 | complète | NEG-001, NEG-009 | — |
| CLE-02 | complète | NEG-001, PSK-046, NEG-049 | dépend de SYRS-ENV-03 et SYRS-ENV-04 |
| CLE-03 | complète | NEG-010, NEG-036, NEG-050 | dépend de SYRS-ENV-14 |
| CLE-04 | complète | NEG-017, NEG-044 | — |
| CLE-05 | complète | NEG-010, PSK-012, PSK-025, PSK-053, SEC-008, SEC-009 | — |
| CLE-06 | complète | NEG-017, NEG-045 à NEG-048 | — |
| ETAT-01 | complète | PSK-009, PSK-023, PSK-024, PSK-056 | — |
| ETAT-02 | complète | PSK-001, PSK-004, PSK-043 | — |
| ETAT-03 | complète | PSK-002, PSK-003, PSK-006, PSK-026, PSK-027, PSK-051, PSK-060 | dépend de SYRS-ENV-03 et SYRS-ENV-13 |
| ETAT-04 | complète | PSK-007, PSK-041, PSK-057 | PSK-057 est plus récente que le catalogue (§5) |
| ETAT-05 | complète | PSK-004, PSK-011, PSK-029, PSK-031, PSK-042, PSK-052, NEG-033 | — |
| ETAT-06 | complète | PSK-005, PSK-048, NEG-043 | — |
| ETAT-07 | complète | ADM-006, ADM-014 à ADM-021, ADM-031, ADM-040, PSK-010, PSK-044, TUN-010 | — |
| ETAT-08 | complète | PSK-007, PSK-008, PSK-037, SEC-015 | — |
| ETAT-09 | complète | NEG-007, NEG-038, PSK-008, ORI-008, ORI-009, ORI-018 | — |
| VIE-01 | divergence | PSK-017, PSK-019, PSK-047 | **tranché le 24 décembre 2026 : V5 a raison**, le tunnel est parfois trop étroit pour porter QUIC. V5 §7.6 et le code sont déjà ainsi ; le catalogue est à corriger |
| VIE-02 | complète | PSK-018, PSK-034, PSK-035, PSK-036, PSK-046 | — |
| VIE-03 | complète | PSK-013, PSK-014, PSK-016, PSK-028, PSK-029, PSK-045, PSK-053, PSK-058 | le plafond strict du dossier est en plus (§5) |
| VIE-04 | complète | NEG-003, PSK-020, PSK-030, PSK-039, PSK-049 | — |
| VIE-05 | complète | NEG-016, PSK-015, PSK-021 | — |
| VIE-06 | complète | ADM-004, ADM-024, PSK-015, PSK-032, PSK-033 | — |
| VIE-07 | complète | NEG-019, NEG-032, PSK-022, PSK-036, PSK-050, PSK-054, PSK-061 | le temps de reprise reste proposé (PERF-10) |
| VIE-08 | complète | NEG-016, PSK-031, PSK-062 | — |
| VIE-09 | divergence | ORI-001, ORI-002, ORI-023 à ORI-026, PSK-050 | **tranché le 24 décembre 2026 : ADR-001 §3 bis amendé**. Une connexion demandée qui échoue, ou un plantage d'Orion, rétablit l'accès ; un tunnel établi puis perdu garde sa protection. V5 §11.4, §12.2 et §17.1 corrigés le 25 décembre ; le catalogue est à corriger ; ECA-37, ECA-43 |
| OBS-01 | complète | NEG-006, NEG-013, NEG-025, OPS-001, NEG-051 | le temps de réponse n'est pas promis constant (V5 §17.3, SEC-RIS-11) |
| OBS-02 | complète | PSK-020, PSK-049, PSK-063 | — |
| OBS-03 | complète | NEG-014, NEG-015, NEG-016, NEG-030, NEG-031, NEG-052 | — |
| OBS-04 | complète | NEG-012, NEG-020, API-011 | — |
| OBS-05 | complète | FW-014, FW-027, NEG-018, SEC-001, SEC-004, SEC-009 | dépend de SYRS-ENV-03 et SYRS-ENV-06 |

Les 25 exigences écrites le 24 décembre 2026 pour combler les manques reprennent des
règles de V5 ; aucune ne change le protocole. Leurs verdicts sont dans la
[RTM](RTM.md#4-du-logiciel-aux-tests).

## 4. Exigences sans obligation

Le catalogue porte sur la négociation v5. Le pare-feu, le TPM, les mises à jour,
l'adressage, l'API, l'exploitation et les cérémonies d'Astra sont hors de son périmètre,
sauf les exigences citées au §3. Elles se vérifient par `T`, `C`, `I` ou `A`.

Dans les domaines `NEG`, `PSK` et `ADM`, ces exigences n'ont pas d'obligation :

| Exigence | Sujet |
| --- | --- |
| SRS-PSK-038 | libérer l'ancien PSK avant de changer de profil |
| SRS-PSK-040, SRS-PSK-055 | refus d'un renouvellement manuel |
| SRS-ADM-005 | ne jamais écrire depuis la vue publique expurgée |
| SRS-ADM-032 | avertir quand un retrait passe outre un verrou |
| SRS-ADM-033 | refus par l'API d'un PSK statique déjà remplacé |
| SRS-ADM-034 | couper avant de signer une révocation |

## 5. Garanties plus récentes que le catalogue

Une preuve faite sur le catalogue de novembre ne vaut pas pour ces garanties. Elles
demandent une propriété nouvelle ou revue.

| Garantie | Exigences | Depuis | Dans V5 |
| --- | --- | --- | --- |
| commit refusé si le fichier ne porte plus l'identité PQ du pair | SRS-PSK-057 | 24 décembre 2026 | oui, §11.2 |
| renouvellement par le port public si le tunnel est trop étroit | SRS-PSK-047 | après `fced071d` | oui, §7.6 |
| plafond strict au-dessus du retrait : 25 h et 120 Gio | SRS-PSK-058, PAR-55, PAR-56 | 24 décembre 2026 | non |
| protection du poste dès la demande de connexion, levée si elle échoue | SRS-ORI-024, SRS-ORI-026 | réalisé le 25 décembre 2026 (ECA-37, ECA-43) | non |
| accès du poste rétabli après un plantage d'Orion | SRS-ORI-023 | 24 décembre 2026 ; la protection dans ce cas n'est **pas** une garantie | non |
| délai de coupure d'un poste retiré | SYS-15, PERF-12 | **valeur proposée**, non décidée | non |

SRS-PSK-056 n'en fait pas partie : V5 §11.1 et ETAT-01 demandaient déjà cette
réservation indivisible. Le retrait à 24 h et 100 Gio (SRS-PSK-013, SRS-PSK-045) non plus :
c'est la règle de V5 et de VIE-03.

## 6. Hypothèses

La campagne juge elle-même l'appui de ses 20 hypothèses : 13 « non justifiées », 6 qui
demandent une mesure sur cible, 1 qui relève d'une décision d'exploitation. « Non
justifiée » veut dire qu'une partie au moins n'a pas encore de source démontrée, pas
qu'elle est fausse.

Les hypothèses SYRS-ENV-11 à SYRS-ENV-16 ont été ajoutées au
[SyRS §2](SyRS.md#2-hypothèses-denvironnement) après ce rapprochement : le dossier les
supposait sans le dire. Les exigences touchées par une hypothèse se lisent au §3, par ses
obligations.

| Campagne | Ce qu'elle suppose | Dossier | Obligations qui en dépendent | Valide en production ? Comment le savoir | Si elle est fausse |
| --- | --- | --- | --- | --- | --- |
| HYP-01 | TLS et QUIC lient un message à sa connexion | SYRS-ENV-16 | IDE-01, IDE-02, IDE-03, AUT-01, FRA-02, FRA-03, OBS-01, OBS-03, VIE-01 | bibliothèques épinglées ; avis de sécurité suivis en CI | l'identité du pair n'est plus sûre |
| HYP-02 | une signature ML-DSA ne se forge pas | SYRS-ENV-04 | AUT-01, AUT-02, AUT-03, IDE-03, IDE-04, ENR-03, ENR-06, ENR-08, FRA-02, FRA-03, VIE-04 | admis, norme FIPS 204 | tous les messages signés tombent |
| HYP-03 | ML-KEM protège le secret | SYRS-ENV-04 | CLE-01, CLE-02, CLE-05 | admis, norme FIPS 203 | la protection post-quantique tombe |
| HYP-04 | deux tirages honnêtes diffèrent | SYRS-ENV-05 | FRA-01, FRA-02, FRA-03, CLE-02, CLE-04, ENR-03 | admis ; une machine clonée est à exclure | rejeu et réutilisation possibles |
| HYP-05 | une écriture synchronisée survit à un redémarrage | SYRS-ENV-11 | ENR-04, ENR-05, ETAT-04, ETAT-07, ETAT-08, ETAT-09, VIE-07 | **à mesurer** : coupure de courant sur la gateway | plancher et compteurs peuvent reculer |
| HYP-06 | un nettoyage exécutable finit par s'exécuter | aucune | ETAT-05, VIE-05, VIE-08 | à démontrer par la campagne | le pair reste bloqué ; la sûreté tient |
| HYP-07 | l'adversaire a les droits du scénario | SEC-ADV-01 à SEC-ADV-10 | toutes | sans objet : c'est le modèle d'attaque | sans objet |
| HYP-08 | WireGuard authentifie son pair | SYRS-ENV-03 | IDE-02, AUT-03, ETAT-03, VIE-01, VIE-04, VIE-09, OBS-05 | admis pour le protocole ; **à mesurer** pour l'interface | l'adresse de tunnel ne prouve plus rien |
| HYP-09 | un handshake utilise le PSK posé | SYRS-ENV-03 | ETAT-03, AUT-03, VIE-02, VIE-06, CLE-02 | **à mesurer**, sous Linux et sous Windows | le commit ne prouve plus le PSK |
| HYP-10 | l'empreinte est comparée hors bande | SYRS-ENV-08 | ENR-01, ENR-02, ENR-06 | procédure humaine : rien ne la contrôle | fausse gateway acceptée |
| HYP-11 | l'attaquant local a les droits du scénario | SYRS-ENV-01, SYRS-ENV-02, SYRS-ENV-10 | ENR-04, ENR-07, ETAT-04, ETAT-07, ETAT-08, ETAT-09, CLE-05, OBS-05 | configuration de la machine à inspecter | secrets lisibles |
| HYP-12 | une empreinte n'a pas de collision | SYRS-ENV-04 | IDE-02, IDE-03, IDE-04, ENR-02, ENR-06, FIL-02 | admis | confusion d'identités |
| HYP-13 | HMAC est sûr pour ces usages | SYRS-ENV-04 | CLE-03, ENR-03, OBS-01 | admis | l'engagement statique fuit |
| HYP-14 | HKDF est sûr pour ces usages | SYRS-ENV-04 | CLE-01, CLE-02, CLE-05 | admis | le PSK dérivé n'est plus sûr |
| HYP-15 | les horloges tiennent les bornes déclarées | SYRS-ENV-07, SYRS-ENV-12 | FRA-01, FRA-04, ENR-02, IDE-03, IDE-04, VIE-03, VIE-06, VIE-07, OBS-03, FIL-03 | **à mesurer** : veille réelle, pause d'hyperviseur | un PSK peut dépasser 24 h |
| HYP-16 | le réseau et le noyau finissent par répondre | aucune | VIE-05, VIE-07, VIE-08, ETAT-05, ETAT-06 | sans garantie | pas de reprise ; la sûreté tient |
| HYP-17 | l'adversaire futur a les captures | SEC-ADV-01 | CLE-02, CLE-05 | sans objet : c'est le modèle d'attaque | sans objet |
| HYP-18 | WireGuard rapporte des états exacts | SYRS-ENV-13 | ETAT-02, ETAT-03, ETAT-05, ETAT-08, AUT-03, VIE-04, VIE-06, VIE-09 | **à mesurer**, sous Linux et sous Windows | le commit et les retraits se trompent |
| HYP-19 | un PSK statique a assez d'aléa | SYRS-ENV-14 | CLE-03, CLE-04, CLE-06 | le code ne contrôle que la longueur et le format ; V5 §9.1 laisse le reste à l'outil qui produit le PSK, et aucun n'a été trouvé dans le dépôt | recherche hors ligne possible |
| HYP-20 | le secret X25519 de l'invitation reste inconnu | SYRS-ENV-04, SYRS-ENV-05 | ENR-03 | admis | possession WireGuard non prouvée |

La campagne propose aussi 21 hypothèses candidates `HC-nn`. Trois touchent
l'exploitation :

| Campagne | Sujet | Dossier |
| --- | --- | --- |
| HC-07 | 32 connexions par minute et par adresse : des postes légitimes derrière un même NAT peuvent se gêner | limite connue, PERF §3 |
| HC-09 | un seul programme pilote l'interface WireGuard | SRS-TUN-008, SYRS-ENV-15 |
| HC-10 | l'état du générateur n'est pas dupliqué par un clone ou un instantané | SYRS-ENV-05 |

## 7. Menaces

| Campagne | Sujet | Scénario du SEC |
| --- | --- | --- |
| MEN-01, MEN-04 | fausse ancre, fichiers d'enrôlement modifiés | SEC-SCN-02, SEC-SCN-16 |
| MEN-02 | demande composée de preuves de plusieurs personnes | SEC-SCN-16, en partie |
| MEN-05 | amorçage d'une fausse gateway | SEC-SCN-02 |
| MEN-06 | certificat valide mais pair non admis | SEC-SCN-07, SEC-SCN-08, SEC-SCN-10 |
| MEN-08, MEN-09 | rejeu et détournement de messages | SEC-SCN-03 |
| MEN-11, MEN-29 | baisse du niveau de protection | SEC-SCN-04 |
| MEN-13, MEN-28 | capture puis divulgation de clés | SEC-SCN-01, SEC-SCN-20 |
| MEN-15 | confirmation sans preuve WireGuard | SEC-SCN-07 |
| MEN-17 | retrait concurrent d'une mutation | SEC-SCN-10 |
| MEN-20, MEN-21 | agir sur le PSK d'un autre pair | SEC-SCN-08 |
| MEN-22 | déduire qui est admis | SEC-SCN-06 |
| MEN-23 | saturation | SEC-SCN-05 |
| MEN-24 | accès local aux secrets | SEC-SCN-11, SEC-SCN-14 |
| MEN-26 | restauration d'un ancien état | SEC-SCN-12 |
| MEN-27, MEN-30 | trafic pendant une transition ou une panne | SEC-SCN-09 |
| MEN-03, MEN-07, MEN-10, MEN-12, MEN-14, MEN-16, MEN-18, MEN-19, MEN-25 | invitation disputée, rotation en cours, messages ambigus, aléa en panne, engagements corrélés, concurrence, panne de disque, veille et horloge, commit perdu | **aucun** : à ajouter au SEC, ou à écarter avec une raison |

## 8. Écarts

Les deux registres restent séparés et gardent leurs identifiants. L'état est celui de la
branche de la campagne à `149d1e7c`, le 26 décembre 2026.

| Campagne | Écart | Sujet | État côté campagne |
| --- | --- | --- | --- |
| D-65 | ECA-04 | certificat PQ de plus de 825 jours | décidé par le responsable (DEC-23), corrigé le 26 décembre 2026 |
| D-66 | ECA-27 | certificat de gateway auto-signé | décidé et corrigé, voir ci-dessous |
| D-70 | ECA-28 | cadence des négociations d'Orion | décidé et corrigé, voir ci-dessous |
| D-71 | ECA-34 | magasin d'identité sous Windows | preuve disponible, voir ci-dessous |
| D-78 | ECA-26 | épingles modifiées sans révocation | décidé et corrigé, voir ci-dessous |
| D-81 | ECA-24 | poste retiré puis réadmis | décidé et corrigé, voir ci-dessous |
| D-93 | ECA-25 | ancien PSK rendu après un retrait hors ligne | décidé et corrigé, voir ci-dessous |
| D-100 | ECA-29 | retrait annoncé mais pas appliqué, commande locale | corrigé |
| D-101, D-108 | ECA-30 | validation de configuration | corrigé |
| D-104 | ECA-31 | PSK gardé par Orion | corrigé |
| D-105 | ECA-32 | double saut d'horloge | limite écrite dans V5 |
| D-107 | ECA-33 | état peu visible, scripts sans verrou | corrigé |
| D-109 | ECA-41 | handshake daté du futur côté Orion | corrigé |
| D-110 | ECA-31 | PSK gardé par le pilote d'Orion après 24 h | corrigé |
| D-111 | ECA-37, ECA-43 | trafic pendant et après une connexion échouée | corrigé le 25 décembre 2026 |
| D-112 | ECA-39 | plafond du PSK | corrigé ; livraison acceptée (question 24) |
| D-113 | ECA-40 | épingles comparées au commit | corrigé |
| D-114 | ECA-42 | `up` avant le commit | corrigé |
| D-115, D-123 | ECA-38 | révocation répétée | corrigé côté Orion (D-115) et côté gateway (question 17) |
| D-125 | ECA-46 | retrait par l'API | corrigé avec D-147 (question 27), dans `main` |
| D-126, D-131 | ECA-47 | corps d'API ancien | corrigé (question 18, puis lot de la campagne) |
| D-127 | ECA-48 | épingles contredites | corrigé, marque comprise (question 27) |
| D-130, D-138 | ECA-49 | révocation dont l'époque saute | corrigé côté Orion (questions 19 et 20) ; la purge reste une limite connue |
| D-136, D-139 | ECA-45 | abandon d'une rotation de gateway | corrigé, 6.10.2 |
| D-143 | ECA-50 | clé de service d'Astra | reporté (question 23) |
| D-153 | ECA-52 | candidat sans plafond côté gateway | corrigé par la campagne, 6.11.13 ; D-154 et D-155 corrigés |
| D-156, D-157 | ECA-44 | renouvellement bloqué | corrigé, 6.9.6 |
| D-158 | ECA-51 | alerte de redémarrage | corrigé, 6.9.8 |
| D-182 | ECA-55 | gateway bloquée par une transition jamais publiée | corrigé (question 30) : côté gateway par la campagne (Helios 6.11.17), côté Astra et outil opérateur à part ; répond à D-195, où aucun outil ne signait un abandon tardif |
| D-185 | ECA-56 | sortie d'urgence d'une gateway révoquée | publication par le parcours : corrigée à part (question 31) ; demande toutes les cinq minutes (D-188) : par la campagne (Orion 7.11.13) ; la chaîne entière est jouée par `scripts/emergency_exit_trial.py` (VTR-50) |
| D-189 | ECA-57 | gateway révoquée qui négocie encore | corrigé (question 32) |
| D-199 | ECA-62, ECA-74 | causes des refus nommées au journal | corrigé ; le dernier cas, à la confirmation, sous ECA-74 |
| D-202 | ECA-76 | statut d'un `release` indépendant de l'état du slot | corrigé |
| D-203 | ECA-76 | gateway sans service de négociation décrite au §7.5 | corrigé |
| D-204 | ECA-77 | fermeture observée pendant la préparation et l'attente du handshake | corrigé |
| D-198 | ECA-63 | restes de D-185 et D-189 : confirmation, ordre, délai, refus de publier | corrigé, à part ; le `network.toml` amputé est un comportement voulu, écrit en V5 §11.1 |
| D-190 | ECA-59, ECA-61 | routes retirées à chaque nouvelle pose | corrigé sous Linux : pair seul remplacé, à part (ECA-59), et routes de garde de la campagne (Orion 7.11.11) ; sous Windows, l'adaptateur n'est plus arrêté (ECA-61), essayé dans la CI |
| D-191 | ECA-60 | textes de la retenue ; plantage sous Linux | SDD et V5 §11.4 corrigées ; sous Linux, un gardien retire l’interface quand le moteur meurt |
| D-194 | ECA-48 | pair remis démon arrêté | corrigé si le retrait a été vu par le démon, à chaud ou à un démarrage ; retiré puis remis pendant un même arrêt, il reste admis (limite de la V5 §11.1) |
| D-193 | — | décision de l'opérateur jetée en silence à la relecture | corrigé par la campagne (Helios 6.11.19) : la reprise la jette et dit qu'Astra a pu la recevoir |
| D-192 | — | nom résolu dans le tunnel mort ; tunnel complet sans `/0` | corrigé par la campagne (Orion 7.11.13) : sous Linux, une famille couverte entière est routée comme sa route par défaut |

Corrigés sans écart ouvert ici : D-116 à D-118, D-120 à D-122, D-124, D-128, D-129, D-132 à
D-135, D-137, D-140 à D-142, D-144, D-145, D-147 à D-151, D-159, D-160, D-163 à D-169,
D-171 à D-177, D-179 à D-181, D-183 et D-184. Clos sans correction : D-146, et D-161 et
D-162 (macOS, hors périmètre). D-152 est corrigée par la campagne (Orion 7.11.9).
Corrigées par la campagne le 26 décembre 2026 (Orion 7.11.13) : D-187 (remontage aussi depuis
`Failed`) et D-188 ; D-186 est écrite dans ROTATION §7.3. D-170 est couvert : Orion redemande déjà
dans le même tour, et la limite de l'abandon signé sous l'ancienne `CA-PQ` est écrite au
§6.3. D-178 est corrigée par la campagne (Helios 6.11.14) ; sa borne horaire est levée
par D-182 : l'abandon reste possible tant qu'Astra n'a pas publié la transition.

**À transmettre à la campagne** :

1. D-71 peut être clos : la CI Windows a exécuté les tests `sealed_store` (VTR-22).
2. D-109 est corrigé (ECA-41 soldé). D-119 devrait l'être aussi : sous Linux, la socket de
   négociation d'Orion porte la marque du tunnel et sort hors de lui (ECA-37, Orion 7.11.8).
   À vérifier par la campagne, sans essai sur un réseau réel à ce jour. La remise en place
   d'une interface disparue (D-160, D-180) bloque désormais le trafic avant la négociation.
3. **VIE-01 : le catalogue est à corriger**, par décision du responsable du 24 décembre
   2026. Phrase proposée : « Le renouvellement passe par le tunnel. Exception, décidée
   avant toute tentative : si la MTU du tunnel ne porte pas QUIC, il passe par le port
   public (V5 §7.6). Un échec n'est jamais un motif de changer de chemin. »
4. **VIE-09 : le catalogue et V5 sont à corriger**, par décision du même jour. Phrase
   proposée : « L'échec d'une connexion demandée par l'utilisateur rétablit l'accès normal
   du poste, une fois l'échec affiché ; l'arrêt brutal d'Orion aussi. La perte d'un tunnel établi conserve la protection
   de routage, même si la reprise automatique échoue. »
5. Les fiches manquantes ont été ouvertes : D-111 à D-114, et D-115 pour ECA-38.
6. D-108 est corrigé, PSK statique compris (ECA-30 soldé).
7. **D-66, D-78 et D-81 sont tranchés et corrigés** le 24 décembre 2026, hors de la
   campagne et avec l'accord du responsable. La campagne les reçoit en fusionnant `main`.
   Fiches et modèles sont à mettre à jour ; la relecture par un relecteur distinct reste
   à faire.
   - D-66 : un Orion qui a une ancre `CA-PQ` refuse un certificat de gateway auto-signé.
   - D-78 : des épingles que la fiche du registre contredit sont refusées ; le pair garde
     les siennes et le reste de la publication est appliqué.
   - D-81 : une modification par l'API est refusée si la configuration courante ou le
     fichier a changé depuis sa construction ; un retrait n'est jamais refusé pour cela.
8. **D-70 est tranché** le 24 décembre 2026, par le texte : V5 §13 étape 7 ne promet plus
   de nombre de négociations par minute. Le même jour, la limite par adresse passe de 8 à
   32 par minute (V5 §4.5) : l'hypothèse HC-07 et toute borne tirée de l'ancienne valeur
   sont à reprendre. La limite par identité reste à 8. S'y ajoute une borne nouvelle, 32
   négociations simultanées par adresse (SRS-NEG-052), à reporter dans OBS-03.
9. **D-93 est tranché et corrigé** le 24 décembre 2026, points (1) et (3) : l'identité
   d'admission comprend un identifiant tiré à chaque admission, et chaque entrée de la
   table scellée porte l'empreinte de son admission (V5 §11.1). Rien n'est détruit au
   démarrage. Les modèles qui prennent les deux épingles pour toute l'identité
   d'admission sont à reprendre. La correction touche `static_psk.rs`, comme D-107.

**Réponses du responsable, 25 décembre 2026, 26 décembre pour les questions 27 à 34, et 27 décembre pour la question 35.** Les numéros sont ceux de
`gov-review/HEBDO-2026-12-23/PASSE.md` §3.

Consigne générale : entre plusieurs solutions, la campagne choisit **la plus fiable pour la
sécurité**, comme DEC-22 (1). Elle demande encore l'avis du responsable quand une correction
relâche une garantie, change un format ou coupe un parc déployé.

| Question | Réponse | Correction |
| --- | --- | --- |
| 2 | garder la règle actuelle, la plus prudente, avec la consigne ci-dessus | aucune |
| 4 | refuser de démarrer si un registre a déjà existé (ECA-54) | faite, à part |
| 6 | clé aléatoire au lieu d'une clé nulle pour un pair `ml_kem` sans PSK (ECA-53, SRS-PSK-068) ; un modèle où le slot vide vaut « clé nulle » est à reprendre | faite, à part |
| 7 | essai sur un vrai poste Windows avant tout déploiement d'Orion | responsable |
| 11 | refuser au-delà de 825 jours (ECA-04), après inventaire des certificats en service | faite, à part ; aucun certificat en service ne dépasse, selon le responsable |
| 12 | non : adresse, droit `admin`, PSK statique et plancher ne valent pas une nouvelle admission (V5 §11.1) | aucune |
| 15, 16 | réglées par ECA-25 | faite, Helios 6.9.5 |
| 17 | dernière révocation gardée en mémoire, rien sur disque (ECA-38) | faite, à part |
| 18 | jeton de version exigé par `POST /api/network` (ECA-47) | faite, à part ; D-131 corrigé avec D-125 |
| 19, 20 | révocation signée d'époque supérieure acceptée ; déjà appliquée, sans effet (ECA-49) | faite, à part |
| 21, 22 | ROTATION §4.2 et §6.3, ADR-008 §8 : l'époque de l'abandon est consommée, et le poste accepte l'abandon signé (ECA-45) | campagne, sur `fix/formal-D-136` |
| 23 | reporter la rotation de la clé de service d'Astra (ECA-50) | faite, texte seul |
| 24 | (a) à (d) : garder ce qui est livré, puis essayer sur la gateway | aucune |
| 25 | non : macOS est hors périmètre ([ROADMAP](../ROADMAP.md), ADR-001). D-161 et D-162 peuvent être classés sans correction | aucune |
| 26 | oui (D-164) : Orion écrit la validation signée d'une récupération avant de l'envoyer, dans un fichier à part à côté de son coffre, sans rien demander à l'utilisateur. Il renvoie ces octets à l'identique, puis efface le fichier à la réponse ou à l'échéance de l'opération | campagne |
| 27 (a) | oui (D-125) : si le pare-feu échoue pendant la publication d'un changement d'identité, le pair concerné est coupé jusqu'à une réécriture ou un redémarrage | faite, lot de la campagne repris de `fix/formal-D-125` |
| 27 (b) | oui (D-127) : un pair retiré puis remis avec son ancienne ligne est refusé ; il faut l'admettre de nouveau par `peer add` | faite, lot de la campagne repris de `fix/formal-D-125` |
| 27 (c) | oui (D-127) : une marque persistée dans le registre maintient ce refus après un redémarrage. Le changement de format est accepté | faite : marque `pins_refused` de la fiche, écrite par la campagne au refus (Helios 6.11.16), étendue à part au retrait |
| 28 | non : Orion n'essaie pas son candidat après `activation_at` quand la réponse du renouvellement s'est perdue. La limite reste écrite | aucune |
| 30 | oui (D-182, ECA-55) : la gateway accepte, après `activation_at`, l'abandon d'une transition d'identité **jamais publiée**, et d'elle seule. ROTATION §6.3 est à changer | faite, à part ; Astra l'accepte aussi, car l'outil y dépose d'abord |
| 31 | (a) (D-185, ECA-56) : un poste sans tunnel qui n'a pas reçu le remplaçant est réenrôlé ; pas d'import hors ligne. Le parcours de révocation de l'opérateur publie lui-même le remplaçant, geste irréversible à annoncer comme tel | faite, à part, avec D-188 (demande toutes les cinq minutes) |
| 32 | non au refus d'office (D-189, ECA-57) : la gateway révoquée continue de négocier jusqu'à son redémarrage, pour distribuer le remplaçant. Les journaux et l'alerte doivent le dire, un délai maximal de redémarrage est écrit, et l'opérateur a une option explicite « couper maintenant » | faite, à part : délai de 24 heures |
| 33 | acceptée (D-191) : sous Linux, si le moteur d'Orion meurt pendant une connexion, les routes de garde restent jusqu'à son prochain démarrage | depuis, un gardien les retire avec l'interface (ECA-60) ; la limite ne vaut plus que sans lui |
| 34 | oui (D-182) : Astra et l'outil opérateur acceptent aussi l'abandon tardif | déjà faite, à part |
| 35 | oui (D-196) : Astra garde la première révocation de gateway, refuse une seconde différente au même numéro, et relaie elle-même la première jusqu'à ce que la gateway l'applique, même si cela coupe le parc plus tard | faite, à part, le 27 décembre 2026, avec ECA-67 : la révocation prenait son numéro dans le mauvais compteur, et la gateway la refusait. Un modèle où la gateway accepte le numéro tiré du compteur de décisions est à reprendre |
| décision du 26 décembre | une identité préparée, jamais publiée, date passée : `heliosd` redémarre avec son identité actuelle (ROTATION §6.3) | faite, à part |
| décision du 26 décembre | la gateway garde la trace de ses propres certificats révoqués ; liste pleine, elle révoque quand même, avec une erreur au journal (ECA-64, ROTATION §10.2) | faite, à part |
| décision du 26 décembre | la propriété `PROP-CLE` reste à la campagne | campagne |

La question 29 a été retirée par la campagne. Risque accepté avec la réponse 32 : une clé de
gateway volée reste utilisable jusqu'au redémarrage. « Couper maintenant » doit prévenir que
sans remplaçant installé, avec un port de négociation déclaré, `heliosd` ne redémarre pas.
La campagne fixe la valeur du délai et la soumet au responsable.

« À part » : fait depuis `main`, hors de la campagne, comme D-93.

**Corrections.** La campagne corrige elle-même ses écarts, depuis `main` (DEC-22). Tant
qu'elle est en cours, personne d'autre ne corrige un écart de ce tableau sans se
coordonner avec elle. D-66, D-70, D-78, D-81 et D-93
ont été confiés à part par le responsable, ainsi que les lignes « à part » ci-dessus.

## 9. Accueillir les résultats

Les résultats formels restent dans la campagne. Quand elle livrera, un tableau s'ajoutera
ici, avec une ligne par exigence et par propriété. La ligne de la RTM portera la méthode
`P` et renverra à ce tableau.

| Champ | Contenu | Lieu |
| --- | --- | --- |
| exigence | identifiant `SRS-` | ici |
| obligation et propriété | identifiants de la campagne, par exemple ETAT-01 et `ETAT-01-P02` | ici |
| hypothèses | celles dont le résultat dépend, `HYP-` et `SYRS-ENV-` | ici |
| périmètre | ce qui est couvert, et ce qui ne l'est pas | ici |
| révision | modèle, V5 et code | ici |
| résultat formel | lien vers le verdict de la campagne, jamais recopié | campagne |
| état | valable, ou **à revalider** | ici |
| tests et essais sur cible | comme aujourd'hui | RTM, VTR |
| écarts | comme aujourd'hui | ECARTS |
| verdict global | un seul par exigence | RTM |

Règles :

1. Une preuve ne suffit jamais seule : elle porte sur un modèle. Le verdict de la RTM
   demande aussi les tests du code et, s'il y a lieu, l'essai sur cible.
2. Un résultat passe « à revalider » dès que change l'exigence, une hypothèse, la clause
   de V5 ou le mécanisme qu'il couvre.
3. Une garantie ajoutée après une preuve n'en bénéficie pas (§5).
4. Une hypothèse non vérifiée en production rend le résultat conditionnel, et la RTM le
   dit.
