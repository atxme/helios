# B15 tâche 1 : PROP-FRA (fraîcheur et rejeu)

Lis d'abord `~/.cache/helios-formal/b15/common.md` : il s'applique en entier.

- Registre : `PROP-FRA`, « Décomposer fraîcheur et rejeu », livrable « Propriétés élémentaires, **cas de replay** et traces nominales ».
- Obligations : `FRA-01` (État, Temps), `FRA-02` (Unicité, Accord injectif, État), `FRA-03` (Accord injectif, Authentification), `FRA-04` (Fonctions, Temps).
- Périmètre d'écriture : `formal/properties/prop-fra/` uniquement.
- Consommateurs directs : `TAM-FRA-02` (pilote Tamarin), `TAM-05`, `TLA-01`/`TLA-02`, `TIM-01`, `RUST-01`/`RUST-02`. Tes identifiants et énoncés doivent leur suffire sans reposer la question.

## Points imposés
1. `FRA-02` : numérotation fixée par le dépôt (`P01` consommation, `P02` = `FRA_02_unique_acceptance`, `P03` = `FRA_02_connection_binding`, `E01`). L'exemple de PROP-SCHEMA est un point de départ à vérifier, pas à recopier : « consommation » (`ChallengeConsumed`) et « acceptation » (`RequestAccepted`) sont deux événements distincts ; l'accord sur la gateway visée relève d'`AUT-01` (tâche 2), dis-le des deux côtés.
2. `FRA-02`, condition B01 : portabilité entre connexions, vers une autre gateway, **après redémarrage**, **indépendamment du cache secondaire** (énoncé qui tient cache vide ou perdu), et atomicité sous concurrence. Chacun est un énoncé ou un cas de replay identifié.
3. `FRA-01` : fraîcheur, liaison à la connexion, unicité, destruction (à expiration, au refus, à la fermeture, selon la phase) et non-rafraîchissement du challenge et de l'échéance absolue sont des énoncés séparés. Le temps relève d'`HYP-15` et des lots TIM.
4. `FRA-03` : réponse, confirmation, commit : trois énoncés au moins, avec rotation et renouvellement.
5. `FRA-04` : bornes arithmétiques et fenêtre (Fonctions) séparées de « l'anti-rejeu dépend du challenge, pas de l'horodatage » ; ce dernier énoncé doit être falsifiable (plusieurs messages dans la même fenêtre).
6. **Cas de replay** : table `RPL-xx` (message rejoué, d'où, vers où, phase, état du cache, redémarrage, divulgation éventuelle, propriété qui l'exclut, événement attendu, `MEN-xx`). Chaque cas est exclu par au moins une propriété, ou déclaré non exclu avec le motif.
7. Réexamen des corrections qui touchent ton lot (`CORRECTIONS.md` §2/§4 ; notamment D-07 à D-13, D-18 et ce que B61 a changé aux §4.5, §6, §8) : prends le texte courant du contrat.

## Livrables
1. `prop-fra.yaml` : `kind: property_registry`, `schema_version: 1`, `task: PROP-FRA`, `batch: B15`, accepté par `validate_property_registry` ; champs ajoutés par le lot pour la réfutation, la mutation, les lots porteurs, la couverture clause par clause et les cas de replay (choisis une forme réutilisable : PROP-IDE puis B16 à B18 la reprendront).
2. `PROP-FRA.md` : en-tête hérité (onze clés, `verdict: ouverte`, `reviewer: à désigner`), couverture, propriétés, cas de replay, révisions (SG-7), ambiguïtés, limites, réserves transmises. Engendré ou contrôlé contre le YAML.
3. Un validateur **réutilisable par les autres lots PROP** : `check_props.py <registre.yaml>…` dans ton dossier (sans argument : ton propre lot), qui s'appuie sur `check_prop_schema.py` et ajoute seulement ce que le schéma ne contrôle pas (couverture des clauses et des natures, atteignabilité qui cite les événements de l'antécédent, lots porteurs existants et de la bonne famille, réfutation et mutation présentes, ancres de lignes, renvois `RPL-xx`, accord `.md`/`.yaml`, symboles d'outil). Dernière ligne `errors: N`, code de retour cohérent. Sois sobre : un cas invalide par règle et par branche distincte, pas des centaines ; l'effort va au fond.
4. Mutations du validateur dans une copie hors dépôt (`~/.cache/helios-formal/b15/mut-t1/`), 3 processus au plus, score et survivants consignés.

## Rapport
`~/.cache/helios-formal/b15/t1-report.md` : choix, sources lues et non lues, ce que le validateur contrôle et ne contrôle pas, mutations, révisions proposées, écarts contrat/code trouvés, questions laissées à PROP-IDE. Réponse finale courte : statut (DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne de contrôles, préoccupations.
