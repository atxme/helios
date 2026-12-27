# B17 tâche 2 : PROP-OBS (observations, bornes, erreurs)

Lis d'abord [common.md](common.md) : il s'applique en entier.

- Registre : la fiche `PROP-OBS` de `formal/TASK-REGISTRY.yaml`.
- Obligations : `OBS-01` à `OBS-05` du catalogue.
- Périmètre d'écriture : `formal/properties/prop-obs/` uniquement.
- Consommateurs directs : lots Tamarin, TLA+, temps, Rust et expérimentation que les fiches nomment.

## Points imposés
1. `OBS-01` : dire **quel** observateur (WAN anonyme, pair admis, API interne) et **quelles** observations sont comparées. Un code uniforme n'établit ni une équivalence de traces ni un temps constant (MEN-22). Une équivalence et une propriété de trace sont deux énoncés.
2. `OBS-01`, engagements statiques : isoler le signal dû à l'engagement des identités déjà visibles (MEN-14). `PROP-CLE` te laisse cette part.
3. `OBS-02` : la cause privée reste dans le journal, le code public ne la donne pas ; reprendre les étages de refus et les transmissions de `PROP-FRA` et `PROP-IDE` (codes de refus, message d'empreinte en double).
4. `OBS-03` et `OBS-04` : bornes par source, identité, connexion et gateway, chacune avec sa constante du contrat. Séparer la borne tenue (Invariant) de la capacité mesurée (Cible, ouverte sans mesure).
5. `OBS-05` : ce que journaux, erreurs et mémoire ne contiennent jamais. Séparer modèle, code (`RUST`) et mesure.
6. Un temps observable n'est jamais prouvé constant par un modèle : nature Cible.

## Livrables
1. `prop-obs.yaml` et `PROP-OBS.md` (tables engendrées), selon la forme de `prop-fra`.
2. `check_obs.py` : importe `check_props.py`, ajoute seulement les règles propres au lot ; `invalid-cases.yaml`, un cas par règle et par branche. Dernière ligne `errors: N`, code de retour cohérent.
3. Mutations du validateur dans une copie sous `~/.cache/helios-formal/b17/mut-t2/`, trois processus au plus ; score et survivants consignés.

## Rapport
`formal/governance/gov-review/B17/t2-report.md`, comme pour la tâche 1. Réponse finale courte : statut (DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne de contrôles, préoccupations.
