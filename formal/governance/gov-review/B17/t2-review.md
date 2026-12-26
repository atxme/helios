# B17 tâche 2, PROP-OBS : relecture distincte

Objet : `git diff 75681d83 0fa51c4a`, Rust lu à `75681d83` (`crates/` et `docs/` inchangés jusqu'à `0fa51c4a`).

**Verdict : à corriger.** 0 critique, 5 importants, 6 mineurs. Le lot est honnête et bien séparé (modèle, code, mesure) et ses six écarts contrat/code sont réels. Mais deux énoncés (OBS-03-P05 et P06) sont faux même pour une gateway conforme, et un modèle les rapporterait contredits à tort.

## Contrôles refaits

- `python3 -B -I formal/properties/prop-obs/check_obs.py` : `elementary=36 reachability=13 profile_traces=16 counter_traces=29 bounds=11 findings=6`, `invalid cases: 85`, `errors: 0`, code 0. `check_props.py` sur `prop-obs.yaml` : `errors: 0`.
- Les 36 fiches élémentaires et les 13 atteignabilités ont le verdict « ouverte ». Aucune mesure n'est déclarée faite.
- Les 58 ancres Rust (propriétés et écarts) portent le texte annoncé à la ligne annoncée.
- Essais à moi, sur le registre modifié en mémoire. Rejetés : verdict « établie sous hypothèses » ou « contredite dans le modèle » sans résultat (C-09), verdict hors liste (C-09), mesure portée par `RUST-05` (X-09, O-03), `EXP-09` donné comme porteur d'OBS-05 (X-09), ancre décalée d'une ligne (O-07), borne inversée (X-24), borne toujours vraie (O-09), P04 et P05 dites « examinées » sans ancre (C-06, X-11), clause retirée (X-02), table modifiée à la main (O-12).
- **Acceptés sans erreur** : écart sans gravité (`severity` retiré de F-05) et révision R-11 supprimée. Le rapport ne prétend pas les contrôler, mais ne le dit pas (m-1).

## Constats importants

- **I-1. OBS-03-P05 et P06 : la fenêtre est ancrée sur le mauvais événement.**
  - Le contrat compte les handshakes d'une source avant les deux plafonds (§13 étape 2, l. 3094), et le budget d'identité après la résolution de l'empreinte, avant le challenge (l. 3098). Le code fait de même (`crates/aether-key-negotiation/src/server.rs:286` et `:395`).
  - Les énoncés ouvrent la fenêtre à `NegotiationPermitAcquired` et à `ChallengeIssued`, qui viennent plus tard. Avec l'évaluateur du lot, P06 est fausse (rang 16) avec un seul certificat : huit connexions admises à 0 s qui demandent leur challenge à 40 s, puis huit à 60 s. P05 est fausse (rang 63) quand une première tentative est comptée puis refusée au plafond.
  - Correction : compter `rank_source` sur `QuicAddressValidated` et `rank_identity` sur `TlsFingerprintResolved` vers un pair, en gardant les conclusions sur le permis et le challenge. Ajouter ces deux traces conformes au registre.
- **I-2. OBS-01-P07 est plus faible que son titre et que la lecture d'AMB-42.** Elle ne compare que l'égalité des engagements. Un engagement fait d'une empreinte stable du PSK suivie de l'identifiant de transaction donne quatre valeurs distinctes : l'énoncé reste vrai, alors que l'observateur relie les sessions. Il faut une équivalence observationnelle (deux systèmes, PSK inchangé ou remplacé) et cette mutation en plus de celle de la v4.
- **I-3. Deux définitions du même événement.** `PROP-FRA` et `PROP-IDE` ajoutent déjà `req` à `RequestReceived` et à `RequestSent` ; ce lot ajoute `claimed_peer_key` et `static_commitment`, qui sont des champs de cette requête. TAM-11 aurait deux signatures. Reprendre `req` et des projections, ou donner la signature commune.
- **I-4. OBS-05-C03 et C04 n'ont pas de propriétaire effectif** (voir R-11).
- **I-5. Non-vacuité en `static_psk` pour OBS-02.** E01 et E02 déclarent les deux modes et exigent `ReleaseApplied` ou un résultat `applied`. Or le release n'existe que pour un slot `ml_kem` (§7.5, l. 1167) et le commit statique laisse `ConfiguredStatic` (`crates/heliosd/src/key_negotiation/protocol.rs:788`), donc sans effet. Restreindre E01 et E02 à `ml_kem` et ajouter une atteignabilité `static_psk` à deux commandes sans effet.

## Constats mineurs

- **m-1.** Contrôler `severity` et l'existence des révisions citées, ou dire que ce ne l'est pas.
- **m-2.** OBS-05-P04 réunit deux énoncés (TPM côté gateway, DPAPI côté client), et §15.4 ne parle que de la gateway. Séparer, et citer pour DPAPI §17.1 (l. 3625) ou §20.2 (l. 3953).
- **m-3.** OBS-05-P01, P02 et P04 couvrent aussi Orion, mais ne revendiquent aucun profil d'hôte client (`ADV-HOST-CLI`, MEN-24).
- **m-4.** `twin_refusals` ne dit pas que les deux refus sont dans la même phase ; seule la portée de P02 le dit. Sans cela, deux raisons de fermeture permises suffisent à la contredire.
- **m-5.** OBS-05-E01 ne contient ni appel ML-KEM ou ML-DSA, ni écriture de clé : elle n'atteint pas ce que P04 et P05 supposent.
- **m-6.** OBS-03-P08 exige la libération avant toute autre admission. Dire que fermeture et libération sont une même étape du modèle, sinon un entrelacement sans intérêt la contredit.

## Révisions (SG-7)

| Révision | Décision | Motif |
| --- | --- | --- |
| R-01 | à corriger | Le besoin est réel et `release_id` est approuvé. Les arguments de `RequestReceived` et `RequestSent` doivent être accordés à ceux de `PROP-FRA` et `PROP-IDE` (I-3). |
| R-02 | approuvée | Trace et équivalence sont bien deux énoncés (MEN-22). |
| R-03 | approuvée, sauf P07 | Paires et exclusion d'`internal` conformes à §5.3. P07 est à renforcer (I-2) ; préciser la phase (m-4). |
| R-04 | approuvée | C'est l'ordre fixé par CT-37 : lecture B, puis A. |
| R-05 | à corriger | La fenêtre fixe est approuvée : une fenêtre glissante donnerait 64 connexions, pas les 96 du §4.5. L'ancrage est faux (I-1). Motif à préciser : une fenêtre ouverte par la première tentative donne 95 connexions vivantes au plus dans mon calcul, 96 étant un majorant ; 63 vaut pour un intervalle ouvert à un bout, 64 si les deux bornes sont comprises. |
| R-06 | approuvée | « et donc sur le pair » (l. 852) ; c'est la lecture la plus sûre. L'ancrage relève de R-05. |
| R-07 | approuvée | Le départ le plus tôt donne la borne la plus stricte. |
| R-08 | approuvée | Écrite au contrat (l. 824 et 848) ; voir m-6. |
| R-09 | approuvée | L'exigence de journal est au §5.3, qui porte sur la négociation. |
| R-10 | approuvée | Aucun événement du référentiel ne porte ces objets. |
| R-11 | refusée en l'état | Le catalogue met ces deux clauses dans OBS-05 et le §7.6 (l. 1291) donne une règle de pare-feu précise, donc énonçable. Les propriétaires nommés ne portent pas OBS-05, et `EXP-03` est déjà `accepted` : la réserve n'y serait pas reprise. L'hôte doit attribuer OBS-05 à des lots ouverts ; ensuite, deux fiches Cible ouvertes. |
| R-12 | approuvée | Conforme à N-3 et à `spec-gate.yaml` l. 69. `ADV-NET` n'y est qu'un champ exigé par le schéma : tout résultat doit citer le profil revendiqué. Compléter selon m-3. |

## Écarts contrat/code

Contrat : `docs/specification/NEGOCIATION-DE-CLE-V5.md`. Code : `P` = `crates/heliosd/src/key_negotiation/protocol.rs`, `S` = `crates/aether-key-negotiation/src/server.rs`. Les gravités sont des propositions.

| Écart | Avis | Contrat | Code | Gravité proposée et remarque |
| --- | --- | --- | --- | --- |
| F-01 | confirmée, incomplète | l. 958 | `P:538`, `P:566`, `P:693`, `P:262`, `P:268`, `S:642` | Moyenne : une signature de confirmation invalide est un signal de sécurité non nommé. Une ligne « rolled back » existe pour la confirmation muette, sans motif. À ajouter : des refus `internal` sans motif nommé, `P:744`, `P:748`, `P:763`, et l'échec de lecture du plan de données (`read_peer`, `transaction.rs`). |
| F-02 | confirmée | l. 852 | `S:395` ; deux générations admises : `crates/aether/src/certificates/state/client_identity.rs:527` | Faible : facteur deux, pour un pair authentifié, pendant un recouvrement seulement. |
| F-03 | confirmée | l. 927 et 928 | `P:648` à `P:665` (`rejected`), `P:742` à `P:749` (`internal`) | Faible : fenêtre étroite, visible du seul pair dont l'admission vient d'être retirée. |
| F-04 | confirmée, connue (CT-37) | l. 1233 contre l. 1243 et l. 2243 | `P:945` à `P:951` ; `crates/heliosd/src/key_negotiation/transaction.rs:1270` | Faible : le contrat se contredit lui-même, c'est à lui de trancher. |
| F-05 | confirmée | l. 1237 et 1240 | `crates/helios-api/src/key_negotiation.rs:223` | Faible : ni slot ni secret. L'écart est que la commande n'est pas authentifiée ; décision de contrat. |
| F-06 | confirmée | l. 824, 848 et 849 | `S:675`, `P:609` à `P:621` | Faible à moyenne : 45 secondes au plus, pour un pair authentifié. Le permis n'est pas non plus rendu pendant `prepare` (`S:582`). À examiner avec le §11.3 (l. 2187), qui compte la fermeture parmi les causes de rollback. |

## Les deux préoccupations du producteur

- **EXP-09 et EXP-03 ne portent pas OBS-05** : exact. Au registre, seuls `RUST-06`, `RUST-07` et `EXP-08` (et `PROP-OBS`) la portent. `EXP-09` porte VIE-01, VIE-04, VIE-09 ; `EXP-03` porte ETAT-03, VIE-09 et est `accepted`.
- **OBS-05-P04 et P05 non examinées en Rust** : exact, et dit dans les fiches (`non_examinée`, sans révision ni ancre). Aucun résultat n'en est tiré. Je ne les ai pas examinées non plus ; le travail reste à `RUST-06` et `RUST-07`.

## Non vérifié

- La suite complète `check-all.sh`, et la cause des six scripts que le rapport dit déjà en échec.
- Les mutations du validateur : le fichier de résultats porte bien 41 survivants ; je ne les ai ni rejoués ni relus un par un.
- Aucun test Rust, modèle ou essai exécuté ; écarts établis par lecture seule. Orion, AWS-LC, scellement TPM et DPAPI non lus.
- L'absence de fiche pour F-01, F-02, F-03, F-05 et F-06 : recherche par mots dans `fixes.yaml`, sans résultat, non exhaustive.
- Les traces par profil et les contre-traces : lues, mais évaluées par le seul validateur du lot.
