# B15 — cadre commun (producteurs et relecteurs)

Campagne de vérification formelle Helios, phase 03 (propriétés). Un lot PROP
**énonce** ce que les lots Tamarin, TLA+, temps, composition, Rust et
expérimentation devront prouver ou mesurer. Il n'établit rien : tout
`current_result.verdict` est `ouverte`.

## Règles
- Worktree `~/helios-wt/formal-b15`, branche `formal-v5/B15`. Pas de push, pas de merge.
- Pas de sous-agent, pas de réseau, pas de cargo, pas d'exécution de Tamarin/TLC (Codex utilise la mémoire de la machine).
- Ne lis ni ne modifie rien dans `~/helios` (checkout de Codex, branche `formal/tamarin-local`).
- Livrables en **français**, code en anglais. Aucun `TODO`. Aucun chemin personnel (`/home/<nom>`) : écrire `~`.
- Commit à chemins explicites seulement (`git commit -m … -- <dossier du lot>`, après `git add <dossier du lot>`) ; jamais `add -A`, `commit -a`, `stash`, `reset`. Message en anglais, terminé par la ligne `Co-Authored-By` que ta session t’indique.
- Ce que tu ne peux pas vérifier dans le dépôt est dit tel quel.
- Commandes lentes : découpe et lance en parallèle (4 processus au plus), vise environ une minute par script.
- Tous les validateurs : `~/.cache/helios-formal/b15/check-all.sh ~/helios-wt/formal-b15`
  (attendu : zéro erreur partout, sauf `check_ind01.py` après ajout d'un `.md` ; ne commite jamais `formal/results/ind-01/`, c'est la clôture qui le régénère).

## Sources, dans l'ordre d'autorité
1. Contrat : `docs/specification/NEGOCIATION-DE-CLE-V5.md` (passe par l'index `formal/specification/audit/aud-01/`, puis lis les sections citées, au SHA courant : le contrat a changé avec B60/B61).
2. Catalogue : `docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md` (table des obligations l. 248-268, lignes de compromission l. 88-103, `MEN-xx` l. 119-147, `HYP-xx` l. 174 et suivantes, fiche attendue l. 314-362).
3. Schéma : `formal/properties/prop-schema/PROP-SCHEMA.md`, `schema.yaml`, exemple `examples/property-FRA-02.yaml`, API `check_prop_schema.py` (`validate_property_registry`).
4. Référentiel `formal/specification/reference/` : `spec-events/events.yaml` (seuls événements admis, SG-1), `spec-state/`, `spec-semantics/` (SR-01 à SR-11, NV-R1 à NV-R3, nommage l. 498-509), `spec-adversary/adversary.yaml`, `spec-hypotheses/hypotheses.yaml` (NV-01, NV-02), `spec-interfaces/interfaces.yaml`, `spec-gate/` (SG-1 à SG-8, décisions CT-xx et AMB-xx, `rust_divergences`), `REVIEW-B1*.md`.
5. Corrections : `formal/governance/CORRECTIONS.md` §2 et §4, `corrections/fixes.yaml` ; `formal/governance/gov-review/ARBITRAGE-B01.md` (conditions B15) ; `formal/governance/DECISIONS.md` (DEC-02, DEC-09, DEC-11 à DEC-18).
6. Code au SHA courant : carte `formal/specification/audit/aud-08/`, puis les fichiers. Le Rust ne tranche jamais une lecture normative (DEC-16).

## Exigences de fond
- **Une propriété élémentaire = un énoncé falsifiable** : événements d'`events.yaml`, quantificateurs explicites, portée. Pas de conjonction fourre-tout ; pas d'énoncé vrai par construction ; aucune hypothèse qui impose le résultat.
- Chaque obligation du lot est couverte **clause par clause** : une table relie chaque membre de phrase de l'obligation (catalogue) à ses `-Pnn`, ou dit explicitement qu'il n'est pas couvert et pourquoi. Chaque nature du catalogue pour l'obligation est portée par au moins une propriété.
- **Non-vacuité par mode** : chaque implication cite une atteignabilité `-Enn` du même registre dont l'énoncé atteint réellement l'antécédent, avec une trace nominale détaillée. En `static_psk` : NV-01, NV-02, population possiblement vide (SG-8). Un mode exclu est justifié.
- Pour chaque propriété : ce qui la **réfuterait** (la trace de contre-exemple attendue) et la mutation de modèle qui doit la produire (`mutation-lot.yaml` quand elle existe).
- Lots porteurs : pour chaque propriété, la ou les tâches de `TASK-REGISTRY.yaml` qui la prouveront (famille `DEC-09` de sa nature). Une propriété de nature Cible reste ouverte sans mesure.
- Ambiguïtés : nommer la décision (`CT-xx`, `AMB-xx`) et la lecture retenue ; à défaut, la lecture la plus défavorable au protocole (R-G2), jamais un choix silencieux.
- Tout changement de quantificateur, population, observable ou condition de compromission par rapport au catalogue est listé dans une section « Révisions » pour approbation du relecteur (SG-7).
- Correspondance Rust : seulement ce qui est lu, avec le SHA lu et l'ancre `fichier:ligne` exacte ; sinon `non_examinée`.
- Écart trouvé entre contrat et code, ou défaut du contrat : ne corrige rien, rapporte-le (la session hôte ouvre les fiches).

## Leçons de B46/B47 (défauts à ne pas refaire)
- Les entrées épinglées changent à chaque clôture (`TASK-REGISTRY.yaml`, `BATCHES.yaml`, `CORRECTIONS.md`, `fixes.yaml`) : leur dérive est une **note**, jamais une erreur, et aucun cas invalide ne contient l'empreinte courante d'un fichier.
- Une affirmation « le script vérifie X » n'est écrite que si une règle le fait et qu'un cas invalide le montre.
- Le `.md` ne recopie pas les énoncés du `.yaml` à la main : il est engendré (en tout ou pour ses tables) par un script commité, et le validateur compare.
- Deux lots ne se renvoient pas la même question l'un à l'autre : un manque a un propriétaire nommé.
