# B17 tâche 2, PROP-OBS : rapport du producteur

Statut : DONE_WITH_CONCERNS (écarts contrat/code à ficher). Corrigé après la relecture distincte (`t2-review.md`) : voir « Correction après relecture ». Branche `formal-v5/B17`, non poussée ; révision lue `d44d569b`, dont `crates/` et `docs/` sont ceux de `61e194db`.
Livrables, dans `formal/properties/prop-obs/` : `prop-obs.yaml`, `PROP-OBS.md`, `check_obs.py`, `invalid-cases.yaml`.
Contenu : 41 propriétés élémentaires (OBS-01 : 9, OBS-02 : 6, OBS-03 : 9, OBS-04 : 6, OBS-05 : 11), 20 atteignabilités, 20 traces par profil, 35 contre-traces, 2 traces conformes, 11 bornes, 6 écarts. Aucun modèle, test ou essai exécuté ; tous les verdicts sont « ouverte ».

## Correction après relecture

Aucun constat de la relecture n'est contesté.

| Constat | Correction |
| --- | --- |
| I-1, R-05 | `rank_source` compte à `QuicAddressValidated`, `rank_identity` à `TlsFingerprintResolved` vers un pair (`none` ne compte pas). Les conclusions restent sur le permis et le challenge. Les deux traces de la relecture sont au registre, CF-OBS-01 et CF-OBS-02 ; la règle O-13 exige qu'elles restent vraies. Vérifié en remettant l'ancien ancrage en mémoire : les deux sont alors rejetées, rangs 16 (P06) et 63 (P05). |
| I-2 | OBS-01-P07 est une équivalence observationnelle de deux systèmes, sur tous les tests de l'observateur. Deux mutants : l'engagement de la v4, et un engagement dont une partie est stable (CT-OBS-30). L'ancien énoncé laisse passer CT-OBS-30 : cas invalide OBI-86. |
| I-3, R-01 | `ChallengeIssued`, `RequestSent`, `RequestReceived`, `RequestAccepted` et `CommitSigned` ont la signature de `PROP-FRA` et `PROP-IDE`, recopiée de leurs registres et contrôlée (O-14). Clé nommée et engagement : projections `cwg(req)` et `commitment(req)`. `ChallengeIssued` et `CommitSigned` n'étaient pas cités par la relecture ; ils avaient le même défaut. |
| I-4, R-11 | OBS-05 ajoutée à EXP-09 (`TASK-REGISTRY.yaml`, et la table d'`EXP-PLAN` que sa règle R-02 compare au registre). Trois fiches Cible ouvertes : P09 (pare-feu fermé ailleurs), P10 (ouvert sur chaque WAN et sur `wg_iface`), P11 (plan de données : origine d'un paquet du tunnel). |
| I-5 | OBS-02-E01 et E02 sont restreintes à `ml_kem` ; E03 et E04 couvrent `static_psk`, sans effet. O-15 exige une atteignabilité par mode et interdit `ReleaseApplied` en `static_psk`. |
| m-1 | Gravité dans une liste fermée, suite à donner, et existence de chaque révision, écart, borne ou trace cités : contrôlées (O-07, O-16). |
| m-2 | OBS-05-P04 : TPM de la gateway seulement. P07 (code) et P08 (mesure) : DPAPI du poste Windows, §20.2 et §17.1. |
| m-3 | Chaque fiche d'OBS-05 dit quel hôte est lu ; le poste client impose `ADV-HOST-CLI` (O-08). |
| m-4 | `twin_refusals` : les deux refus sont dans la même phase. C'est une définition, aucune règle ne la contrôle. |
| m-5 | OBS-05-E02 (création des clés des deux côtés), E03 (vérification, encapsulation, décapsulation) et E04 (`static_psk`, vérification seule). L'écriture d'une clé n'est pas un événement du référentiel : E02 atteint l'événement qui la suit. |
| m-6 | OBS-03-P08 : fermeture et libération sont une seule étape du modèle ; dit aussi à `TLA-11`. |

**Plan de données : pourquoi EXP-09.** Son livrable est « Observations de provenance, routage et état de tunnel » et il consomme déjà IFC-07.c3 (provenance) et IFC-07.c4 (pare-feu). P11 énonce la garantie dont le `release` dépend : la VIP reçue est celle de l'émetteur (§8). Les autres garanties ont déjà leur obligation : effet d'un changement de PSK (ETAT-03, VIE-09), retrait effectif (VIE-04). EXP-03, accepté, n'est pas touché.

**Contrat et code relus à la révision lue.** Depuis `75681d83`, le contrat ne change qu'aux §11.1, §11.2 et §11.4 ; aucune citation du lot n'est touchée. `server.rs`, `protocol.rs` et l'API du `release` n'ont pas changé ; `transaction.rs` a changé et ses ancres sont recalculées. **F-01 à F-06 tiennent toujours**, par lecture seule.

## Choix

- **Trois niveaux séparés** : modèle, code, mesure. Le champ `level` est contrôlé contre les natures et les lots porteurs. Tout temps observable est de nature Cible.
- **OBS-01** : six observateurs déclarés, avec ce qu'ils voient et ne voient pas. Quatre énoncés de trace et quatre équivalences distinctes, chacune avec un seul observateur, les observations comparées et le temps exclu ; une mesure.
- **MEN-14** : OBS-01-P07 isole le signal de l'engagement statique. Elle compare deux couples de sessions aux identités visibles égales, avec et sans changement de PSK ; ces identités ne comptent donc pas dans le signal.
- **OBS-02** : la réponse uniforme a deux énoncés, dans l'ordre fixé par CT-37 (sans exception, puis échec d'écriture écarté). Le premier est attendu contredit.
- **OBS-03, OBS-04** : chaque borne porte sa citation du contrat, sa valeur, la fiche qui la tient et la fiche qui la mesure, ou la raison pour laquelle aucune ne la mesure.
- **OBS-05** : les sept fiches qui lisent un hôte revendiquent un profil hors du noyau (réserve N-3 de B12) ; P05, P09, P10 et P11 n'en lisent aucun.
- Chaque propriété à événements a une contre-trace que l'évaluateur trouve fausse : l'énoncé est satisfiable et réfutable.

## Sources lues et non lues

- Lues : contrat au blob `614f0398`, §2, §4.1 à §4.5, §5, §6, §7.5, §7.6, §9.1, §11.2, §11.3, §13, §15.4, §16, §17, §20 à §22, et la ligne du §8 sur le transport du `release` ; catalogue (OBS, MEN, HYP, compromissions, fiche attendue) ; schéma ; `prop-fra.yaml`, `prop-ide.yaml` ; `events.yaml` ; parties utiles de `semantics.yaml`, `adversary.yaml`, `hypotheses.yaml`, `interfaces.yaml`, `spec-gate.yaml`, `gate.yaml`, `EXP-PLAN.md`, `TASK-REGISTRY.yaml` ; `fixes.yaml` par recherche.
- Rust à `d44d569b`, aux ancres et autour : `aether-key-negotiation` (`server.rs`, `framing.rs`, configuration du transport), `heliosd/src/key_negotiation/protocol.rs` et `transaction.rs`, `helios-api/src/key_negotiation.rs`, `aether/src/secret.rs`, `config.rs` et les certificats en partie.
- Non lues : reste du contrat (§1, §3, §10, §12 hors PSK, §14, §18, §19) ; écriture sur disque de l'identité gateway et du profil client ; sources d'AWS-LC ; Orion, sauf la configuration commune du transport. Les fiches OBS-05-P04, P05 et P07 disent « non examinée ».

## Ce que le validateur contrôle et ne contrôle pas

- Contrôle : les règles communes X-01 à X-27, importées de `check_props.py` ; les règles O-01 à O-16, décrites en tête de `check_obs.py`. Chaque règle O a au moins un cas invalide ; 120 cas en tout.
- Ne contrôle pas : la vérité d'un énoncé dans le protocole ; le sens donné à un prédicat (`twin_*`, `worst_case`) ; les énoncés des neuf fiches sans événement, qui ne sont pas évalués ; qu'une mutation produise l'effet annoncé ; que deux refus jumeaux soient de la même phase ; tous les tests d'un observateur (OBS-01-P07 n'est évaluée que sur ceux d'une trace) ; que le code fasse ce qu'une fiche en dit, au-delà de la présence du texte à la ligne citée ; les transmissions que `PROP-CLE` pourrait adresser à ce lot, seulement comptées dans une note.

## Mutations du validateur

Script `~/.cache/helios-formal/b17/mut-t2/mutate.py`, hors dépôt, trois processus ; les mutants sont construits en mémoire. Opérateurs : condition forcée, opérande ou filtre retiré, `and`/`or` échangés, comparaison inversée ou décalée à la borne, constante entière augmentée de 1. Un mutant est tué si le registre valide est rejeté ou si un cas invalide n'est plus détecté. Les cas invalides à règles communes (OBI-72, OBI-73) ne sont pas rejoués, car `check_props.py` n'est pas muté. Le rendu des tables, `main` et `self_test` ne sont pas mutés non plus.

- Tour précédent, avant la relecture : 425 mutants, 384 tués, 41 survivants.
- Après correction : **559 mutants, 511 tués, 48 survivants** (`result.txt`), avec 117 cas invalides. Trois survivants montraient un trou réel : profil revendiqué vide, cible de trace conforme qui n'est pas une fiche élémentaire, atteignabilité inexistante. Les cas OBI-118 à OBI-120 les tuent ; seuls ces mutants et leurs voisins ont été rejoués (`result-added.txt`, 15 tués sur 15), pas la campagne entière. Restent 45 survivants. 111 des 511 tués le sont par une exception, non par une règle.
- Survivants restants, tous lus :
  - 33 portent sur une valeur par défaut (`x or []`, `x or {}`), sans effet tant que la clé existe ;
  - 7 sont sans effet sur ce registre : rang initial, filtre des compteurs vides, traces des fiches élémentaires, variables et littéraux de l'évaluateur (2), garde de `used_names`, inclusion stricte des profils revendiqués ;
  - 3 ne touchent que du texte ou la note sur `PROP-CLE` ;
  - 2 rendent une règle trop stricte (citation « paraphrase : », transmission « refusée ») : ce registre n'emploie ni l'une ni l'autre.

## Contrôles

- `check_obs.py` : `elementary=41 reachability=20 profile_traces=20 counter_traces=35 conforming_traces=2 bounds=11 findings=6`, `invalid cases: 120`, `errors: 0`. `check_props.py` sur `prop-obs.yaml` : `errors: 0`.
- `validate_registry.py` : `tasks=114 batches=61 errors=0`. `check_exp_plan.py` : `errors: 0` (1 erreur R-02 avant l'alignement de sa table).
- Tous les validateurs (`check-all.sh`), registre corrigé : sortie identique à celle de `61e194db`, avant toute correction. Par rapport à `baseline.txt` : `check_obs.py` en plus, à zéro ; compteurs de `check_corrections.py` changés, toujours `errors=0` ; `check_exp_05.py` passe de 340 à 342 erreurs, déjà à `61e194db`, donc par la fusion et non par ce lot. Six scripts étaient et restent en échec : `check_challenge.py` et `check_core.py` (tam-00), `check_ind01.py` (2), `check_exp_0102.py` (34), `check_exp_0304.py` (81), `check_exp_05.py` (342). Leur cause n'a pas été cherchée ici.

## Révisions (SG-7) à approuver

R-01 à R-12, dans le registre et dans `PROP-OBS.md`. Celles qui changent une population, un observable ou une lecture :

- R-01 : signatures de `PROP-FRA` et `PROP-IDE` reprises ; un identifiant de commande ajouté aux quatre événements de `release` (à intégrer par `SPEC-EVENTS`).
- R-03 : choix des exécutions comparées ; l'étage `internal` est exclu d'OBS-01-P02.
- R-05 : fenêtre de 60 secondes fixe, ouverte par la première tentative comptée, admise ou non. Un modèle peut donc admettre 63 connexions dans un intervalle de 60 secondes ouvert à un bout, 64 si les deux bornes sont comprises. Les 96 du §4.5 sont un majorant : 95 connexions vivantes au plus selon le calcul de la relecture, que je n'ai pas refait.
- R-06 : budget compté par pair, non par empreinte.
- R-07 : les 90 secondes partent de la validation de l'adresse.
- R-08 : OBS-03-P08, place rendue à la fermeture, ajoutée au catalogue.
- R-11 : pare-feu et plan de données énoncés par trois fiches Cible, portées par EXP-09.
- R-12 : hôtes lus et profils hors du noyau pour OBS-05.

## Écarts contrat/code trouvés

Lus à `d44d569b`, non corrigés. Les gravités sont des propositions ; le classement revient à la session hôte. Le texte exact, les ancres et la contre-trace de chacun sont dans `PROP-OBS.md`. Une recherche dans `fixes.yaml` n'a trouvé aucune fiche pour F-01, F-02, F-03, F-05 et F-06.

- **F-01** (§5.3, moyenne) : le journal ne nomme pas le motif dans huit cas. Cinq refus `rejected` : signature de confirmation invalide ; confirmation muette, illisible ou étrangère ; transaction absente ; pair retiré ou plancher relevé juste avant la réservation ; pair absent à l'élévation du plancher (`transaction.rs:675`, trouvé en plus de la liste de la relecture). Trois refus `internal` : transaction ou génération changée au dernier verrou ; échec de signature du commit ; échec de lecture du plan de données.
- **F-02** (§4.5, faible) : budget par empreinte de certificat ; deux certificats admis pour un pair pendant un recouvrement donnent jusqu'à 16 négociations par fenêtre au lieu de 8.
- **F-03** (§5.3, faible) : une admission retirée entre les deux contrôles du commit reçoit `internal` au lieu de `rejected`.
- **F-04** (§7.5, faible) : le statut 500 révèle que le slot était détenu. Déjà connu (CT-37).
- **F-05** (§7.5, faible) : sans service de négociation, 204 est rendu sans comparer la clé nommée ni vérifier la signature. Un commentaire du code dit ce comportement voulu ; aucun secret ni slot n'est en jeu.
- **F-06** (§4.5, moyenne) : une connexion fermée pendant l'attente du handshake garde son permis et sa place, 45 secondes au plus ; il en est de même pendant `prepare`. Le §11.3 compte pourtant la fermeture parmi les causes de rollback.

Hors écart : HC-07 cite encore 8 négociations par adresse, le contrat dit 32 ; le commentaire du limiteur de débit dit « sliding window » alors que sa fenêtre est fixe.

## Questions

1. F-05 : le contrat doit-il décrire une gateway sans service de négociation, ou le code doit-il refuser ?
2. F-06 : la fermeture de la connexion doit-elle interrompre l'attente du handshake, comme le §11.3 le laisse lire ?
