# B17 tâche 2, PROP-OBS : rapport du producteur

Statut : DONE_WITH_CONCERNS (écarts contrat/code à ficher, deux clauses d'OBS-05 sans lot porteur). Branche `formal-v5/B17`, base `75681d83`, non poussée.
Livrables, dans `formal/properties/prop-obs/` : `prop-obs.yaml`, `PROP-OBS.md`, `check_obs.py`, `invalid-cases.yaml`.
Contenu : 36 propriétés élémentaires (OBS-01 : 9, OBS-02 : 6, OBS-03 : 9, OBS-04 : 6, OBS-05 : 6), 13 atteignabilités, 16 traces par profil, 29 contre-traces, 11 bornes, 6 écarts. Aucun modèle, test ou essai exécuté ; tous les verdicts sont « ouverte ».

## Choix

- **Trois niveaux séparés** : modèle, code, mesure. Le champ `level` est contrôlé contre les natures et les lots porteurs. Tout temps observable est de nature Cible.
- **OBS-01** : six observateurs déclarés, avec ce qu'ils voient et ne voient pas. Quatre énoncés de trace et quatre équivalences distinctes, chacune avec un seul observateur, les observations comparées et le temps exclu ; une mesure.
- **MEN-14** : OBS-01-P07 isole le signal de l'engagement statique. Elle compare deux couples de sessions aux identités visibles égales, avec et sans changement de PSK ; ces identités ne comptent donc pas dans le signal.
- **OBS-02** : la réponse uniforme a deux énoncés, dans l'ordre fixé par CT-37 (sans exception, puis échec d'écriture écarté). Le premier est attendu contredit.
- **OBS-03, OBS-04** : chaque borne porte sa citation du contrat, sa valeur, la fiche qui la tient et la fiche qui la mesure, ou la raison pour laquelle aucune ne la mesure.
- **OBS-05** : cinq fiches sur six revendiquent un profil hors du noyau (réserve N-3 de B12).
- Chaque propriété à événements a une contre-trace que l'évaluateur trouve fausse : l'énoncé est satisfiable et réfutable.

## Sources lues et non lues

- Lues : contrat au blob `bf0fb512`, §2, §4.1 à §4.5, §5, §6, §7.5, §7.6, §9.1, §11.2, §11.3, §13, §15.4, §16, §17, §20 à §22 ; catalogue (OBS, MEN, HYP, compromissions, fiche attendue) ; schéma ; `prop-fra.yaml`, `prop-ide.yaml` ; `events.yaml` ; parties utiles de `semantics.yaml`, `adversary.yaml`, `hypotheses.yaml`, `interfaces.yaml`, `spec-gate.yaml`, `gate.yaml`, `EXP-PLAN.md`, `TASK-REGISTRY.yaml` ; `fixes.yaml` par recherche.
- Rust à `75681d83`, aux ancres et autour : `aether-key-negotiation` (`server.rs`, `framing.rs`, configuration du transport), `heliosd/src/key_negotiation/protocol.rs`, `helios-api/src/key_negotiation.rs`, `aether/src/secret.rs`, `config.rs` et les certificats en partie.
- Non lues : reste du contrat (§1, §3, §10, §12 hors PSK, §14, §18, §19) ; écriture sur disque de l'identité gateway et du profil client ; sources d'AWS-LC ; Orion, sauf la configuration commune du transport. Les fiches OBS-05-P04 et P05 disent « non examinée ».

## Ce que le validateur contrôle et ne contrôle pas

- Contrôle : les règles communes X-01 à X-27, importées de `check_props.py` ; les règles O-01 à O-12, décrites en tête de `check_obs.py`. Chaque règle O a au moins un cas invalide ; 85 cas en tout.
- Ne contrôle pas : la vérité d'un énoncé dans le protocole ; le sens donné à un prédicat (`twin_*`, `worst_case`) ; les énoncés des huit fiches sans événement, qui ne sont pas évalués ; qu'une mutation produise l'effet annoncé ; que le code fasse ce qu'une fiche en dit, au-delà de la présence du texte à la ligne citée ; les transmissions que `PROP-CLE` pourrait adresser à ce lot, seulement comptées dans une note.

## Mutations du validateur

Script `~/.cache/helios-formal/b17/mut-t2/mutate.py`, hors dépôt, trois processus ; les mutants sont construits en mémoire. Opérateurs : condition forcée, opérande ou filtre retiré, `and`/`or` échangés, comparaison inversée ou décalée à la borne, constante entière augmentée de 1. Un mutant est tué si le registre valide est rejeté ou si un cas invalide n'est plus détecté. Les cas invalides à règles communes (OBI-72, OBI-73) ne sont pas rejoués, car `check_props.py` n'est pas muté. Le rendu des tables, `main` et `self_test` ne sont pas mutés non plus.

- Premier passage : 433 mutants, 376 tués, 57 survivants. Douze cas ajoutés (OBI-74 à OBI-85) et deux conditions simplifiées.
- Dernier passage : **425 mutants, 384 tués, 41 survivants** (`result.txt`). 79 des tués le sont par une exception, non par une règle.
- Survivants, tous lus :
  - 29 portent sur une valeur par défaut (`x or []`, `x or {}`), sans effet tant que la clé existe ;
  - 7 sont sans effet sur ce registre : rang initial, filtre des compteurs vides, traces des fiches élémentaires, variables et littéraux de l'évaluateur, garde de `used_names`, arguments retirés (aucun ici) ;
  - 3 ne touchent que du texte ou la note sur `PROP-CLE` ;
  - 2 rendent une règle trop stricte (citation « paraphrase : », transmission « refusée ») : ce registre n'emploie ni l'une ni l'autre, et un cas invalide ne peut pas les tuer.

## Contrôles

- `check_obs.py` : `invalid cases: 85`, `errors: 0`. `check_props.py` sur `prop-obs.yaml` : `errors: 0`.
- Tous les validateurs, deux processus, au commit `26c7d84e` : même sortie que le relevé `baseline.txt` pris avant ce lot, plus `check_obs.py` à zéro. Six scripts étaient et restent en échec : `check_challenge.py` et `check_core.py` (tam-00), `check_ind01.py`, `check_exp_0102.py`, `check_exp_0304.py`, `check_exp_05.py`. Leur cause n'a pas été cherchée ici.

## Révisions (SG-7) à approuver

R-01 à R-12, dans le registre et dans `PROP-OBS.md`. Celles qui changent une population, un observable ou une lecture :

- R-01 : arguments ajoutés à six événements (à intégrer par `SPEC-EVENTS`).
- R-03 : choix des exécutions comparées ; l'étage `internal` est exclu d'OBS-01-P02.
- R-05 : fenêtre de 60 secondes fixe, non glissante. Un modèle peut donc admettre 63 connexions dans un intervalle de 60 secondes.
- R-06 : budget compté par pair, non par empreinte.
- R-07 : les 90 secondes partent de la validation de l'adresse.
- R-08 : OBS-03-P08, place rendue à la fermeture, ajoutée au catalogue.
- R-11 : pare-feu et plan de données non couverts ici.
- R-12 : profils hors du noyau pour OBS-05.

## Écarts contrat/code trouvés

Lus à `75681d83`, non corrigés. Le texte exact, les ancres et la contre-trace de chacun sont dans `PROP-OBS.md`. Une recherche dans `fixes.yaml` n'a trouvé aucune fiche pour F-01, F-02, F-03, F-05 et F-06.

- **F-01** (§5.3) : le journal ne nomme pas le motif dans quatre cas, dont la signature de confirmation invalide ; une confirmation muette, illisible ou étrangère ne laisse aucune ligne de journal à cet endroit.
- **F-02** (§4.5) : budget par empreinte de certificat ; deux certificats admis pour un pair pendant un recouvrement donnent jusqu'à 16 négociations par fenêtre au lieu de 8.
- **F-03** (§5.3) : une admission retirée entre les deux contrôles du commit reçoit `internal` au lieu de `rejected`.
- **F-04** (§7.5) : le statut 500 révèle que le slot était détenu. Déjà connu (CT-37).
- **F-05** (§7.5) : sans service de négociation, 204 est rendu sans comparer la clé nommée ni vérifier la signature. Un commentaire du code dit ce comportement voulu ; aucun secret ni slot n'est en jeu.
- **F-06** (§4.5) : une connexion fermée pendant l'attente du handshake garde son permis et sa place, 45 secondes au plus.

Hors écart : HC-07 cite encore 8 négociations par adresse, le contrat dit 32 ; le commentaire du limiteur de débit dit « sliding window » alors que sa fenêtre est fixe.

## Questions

1. R-05 : fenêtre fixe ou glissante ? Le contrat ne le dit pas ; son calcul des 96 connexions ne va qu'avec une fenêtre fixe.
2. F-05 : le contrat doit-il décrire une gateway sans service de négociation, ou le code doit-il refuser ?
3. R-11 : EXP-09 et EXP-03 ne portent pas OBS-05 au registre des tâches. Faut-il leur ajouter cette obligation ?
