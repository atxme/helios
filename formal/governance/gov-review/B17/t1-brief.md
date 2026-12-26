# B17 tâche 1 : PROP-CLE (dérivation et séparation des clés)

Lis d'abord [common.md](common.md) : il s'applique en entier.

- Registre : la fiche `PROP-CLE` de `formal/TASK-REGISTRY.yaml`.
- Obligations : `CLE-01` à `CLE-06` du catalogue.
- Périmètre d'écriture : `formal/properties/prop-cle/` uniquement.
- Consommateurs directs : lots Tamarin, composition, Rust et expérimentation que les fiches nomment. Tes identifiants et énoncés doivent leur suffire.

## Points imposés
1. `CLE-01` et `CLE-02` : séparer accord sur le PSK, liaison au transcript et confidentialité. Une conclusion de secret nomme ses conditions de compromission, par secret et par instant (table l. 88 à 103 du catalogue, événement `SecretDisclosed`), jamais « sauf compromission ».
2. `CLE-03` : l'engagement statique ne donne aucun secret négocié. Le signal de corrélation entre sessions va à `OBS-01` : dis-le, sans l'énoncer ici.
3. `CLE-04` et `CLE-06` : indépendance des sessions et aléa (`HYP`, `HC-10`) ; un aléa indisponible ferme la négociation. Reprends les transmissions de `PROP-FRA`.
4. `CLE-05` : confidentialité persistante et destruction. Distinguer le secret détruit dans le modèle, la zéroïsation en mémoire (nature Implémentation, `RUST`) et la mesure (nature Cible) : ce sont trois énoncés.
5. `static_psk` : aucune garantie post-quantique nouvelle ; NV-01 et NV-02. Un pair `ml_kem` sans PSK reçoit une clé aléatoire (`DEC-25`, ECA-53), jamais nulle.
6. Une propriété établie dans le modèle symbolique ne dit rien de la résistance quantique : la limite est écrite sur chaque carte concernée.

## Livrables
1. `prop-cle.yaml` et `PROP-CLE.md` (tables engendrées), selon la forme de `prop-fra`.
2. `check_cle.py` : importe `check_props.py`, ajoute seulement les règles propres au lot ; `invalid-cases.yaml`, un cas par règle et par branche. Dernière ligne `errors: N`, code de retour cohérent.
3. Mutations du validateur dans une copie sous `~/.cache/helios-formal/b17/mut-t1/`, trois processus au plus ; score et survivants consignés.

## Rapport
`formal/governance/gov-review/B17/t1-report.md` : choix, sources lues et non lues, ce que le validateur contrôle et ne contrôle pas, mutations, révisions (SG-7), écarts contrat/code trouvés, questions. Réponse finale courte : statut (DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne de contrôles, préoccupations.
