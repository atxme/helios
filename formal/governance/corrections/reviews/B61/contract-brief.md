# B61 : diff du contrat (producteur Sonnet)

Campagne de vérification formelle Helios, batch B61 (`FIX-02`). Le classement est fait,
relu et commité. Tu écris la **partie contrat** des fiches classées. Rédige le contrat en
français, commits en anglais.

## Cadre

- Worktree : `~/helios-wt/fix-formal-lot5`, branche `fix/formal-lot5` (tête `befa0f27`).
  Tu commites sur cette branche seulement ; pas de push, pas de merge.
- **Périmètre d'écriture** : `docs/specification/NEGOCIATION-DE-CLE-V5.md` et
  `docs/specification/ROTATION-CERTIFICATS.md`. Rien d'autre : ni `fixes.yaml`, ni le code,
  ni l'ADR (`docs/adr/` est hors périmètre), ni `formal/AGENTS.md`.
- Pas de sous-agent, pas de réseau, pas de cargo.
- Charte du dépôt : `AGENTS.md` racine (contrat en français, pas de marqueur `TODO`, pas de
  version modifiée à la main). Garde le style du document (phrases courtes, pas de
  rhétorique, pas d'abréviation inventée).
- **Règle dure** (`formal/governance/corrections/METHODE.md`) : une correction de contrat
  n'affaiblit jamais une propriété, sauf la fiche `D-55-contrat`, approuvée par le
  responsable. Elle clarifie, lève une contradiction, remplace l'inobservable par une
  exigence vérifiable au moins aussi forte, ou s'aligne sur l'ADR. **Ne décris pas le code
  pour le décrire** : écris l'exigence. Les invariants de l'ADR et d'`AGENTS.md` priment.

## Ce que tu fais

La spécification de chaque correction est la fiche elle-même dans
`formal/governance/corrections/fixes.yaml` : champs `rationale` (ce qui change, réserves
de la revue comprises), `clauses` (lignes au HEAD `bdb4778e`, peut-être décalées de
quelques lignes), `disposition`. La revue du classement,
`formal/governance/corrections/reviews/B61-classement.md`, donne pour chaque fiche les
« changements requis » : applique-les.

Fiches à traiter (partie contrat), **un commit par fiche**, dans cet ordre :

1. Gateway §11 : `D-05`, `D-19`, `D-16`, `D-17`, `D-18`, `D-20`, `D-24`, `D-26`, `D-30`,
   `D-12`, `D-10`.
2. Preuve de handshake : `D-56` (règle de l'état initial : côté gateway, référence lue
   après l'acquittement de la pose, `None` = aucun handshake enregistré pour ce pair ; côté
   Orion, la référence est lue au backend une fois le pair fixé, une référence inconnue fait
   échouer la preuve), puis `D-01` (séquence du *watcher* remplacée partout, §13 étape 6
   aligné, rédaction séparée gateway / Orion, cohérente avec D-56).
3. Orion : `D-31`, `D-40`, `D-51`, `D-32-contrat`, `D-39-contrat`, `D-43`
   (dans `ROTATION-CERTIFICATS.md` aussi), `D-42-contrat`, `D-42-contrat-ancres`,
   `D-55-contrat`.

Pour les fiches `code+contrat` (`D-12`, `D-16`, `D-17`, `D-56`), le contrat énonce
l'exigence **cible** décrite par la fiche ; le code sera corrigé ensuite dans le même lot.
Pas de mention de « code à venir » dans le contrat.

Chaque message de commit : `docs(spec): <résumé> (D-xx)` en anglais, et un corps qui donne
la justification (contradiction levée, exigence remplacée, alignement sur l'ADR) et les
sections touchées.

Après chaque commit, vérifie que le document reste cohérent : pas de renvoi cassé
(numéros de section, ancres), pas de nouvelle contradiction avec une autre section que tu
n'as pas touchée (cherche les autres occurrences des notions que tu modifies : `watcher`,
`séquence`, `configured_static`, `preparing`, « deux secondes », « CA-PQ épinglée »…). Si
une occurrence hors fiche contredit ta correction, corrige-la dans le même commit et dis-le.

## Contrôles avant de rendre

```sh
grep -n 'watcher' docs/specification/NEGOCIATION-DE-CLE-V5.md
for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
```

Le premier ne doit plus rien rendre qui exige un *watcher* inobservable. Tous les
validateurs à `errors: 0` (ou leur équivalent). Supprime tout `__pycache__`.

## Rapport

Écris ton rapport complet dans `~/.cache/helios-formal/b61/contract-report.md` : pour
chaque fiche, le commit, les sections et lignes touchées, le texte avant/après en résumé,
les occurrences hors fiche corrigées, et ce que tu n'as pas pu trancher. Réponse finale
courte : statut (DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), plage de commits, une
ligne de contrôles, préoccupations.
