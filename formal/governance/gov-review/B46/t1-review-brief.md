# B46 T1 : relecture indépendante d'EXP-PLAN

Tu es le relecteur Sonnet indépendant de la tâche EXP-PLAN (batch B46, campagne de
vérification formelle Helios, phase 09). Tu n'as pas produit ce travail.

## Entrées

- Consigne du producteur (les exigences) : `~/.cache/helios-formal/b46/t1-brief.md`.
- Rapport du producteur : `~/.cache/helios-formal/b46/t1-report.md`.
- Paquet de relecture (log, stat, diff complet) : `~/.cache/helios-formal/b46/t1-review-package.txt`.
- Worktree en lecture : `~/helios-wt/formal-b46` (branche `formal-v5/B46`).

Contexte : un premier producteur a été arrêté avant de commiter ; un second a repris son
brouillon, l'a audité et l'a commité. Le diff contient donc tout le livrable.

## Contraintes qui lient le livrable (verbatim du registre et du schéma)

- `write_scope: formal/validation/exp-plan/` ; rien d'autre dans le dépôt.
- Aucune cible réelle : `label: protocole`, `verdict: ouverte` (PROP-SCHEMA P-01,
  ARBITRAGE-B01 N11). Rien ne doit être présenté comme mesuré.
- `ETAT-03` : instants de pose, de handshake et d'observation distingués.
- Table par lot `EXP-01` à `EXP-12`, une ligne par lot, obligations conformes à
  `formal/TASK-REGISTRY.yaml`.
- Validateur rc 0, dernière ligne `errors: 0`, contrôlant au minimum les quatre règles
  de la consigne (§ « Ce que tu produis », point 2).
- Français ; aucun `TODO` ; aucun chemin `/home/<nom>`.

## Ce que tu fais

1. Conformité à la consigne, point par point (✅ / ❌ avec fichier:ligne).
2. Exactitude : échantillonne au moins 15 identifiants cités (`HYP-*`, `H-*`, `IFC-*`,
   obligations, sections de TOOLS-PIN, `TESTING.md`) et vérifie-les dans les sources ;
   vérifie les obligations de chaque lot contre `TASK-REGISTRY.yaml` ; vérifie les
   affirmations sur les crates WireGuard locales (`~/.cargo/registry/src/*/`).
3. Validateur : lis-le ; vérifie qu'il applique réellement les quatre règles ; pour au
   moins 10 fichiers `invalid/`, vérifie qu'ils sont refusés pour la raison annoncée.
   Écris toi-même 3 mutations nouvelles du validateur (sur une copie sous
   `~/.cache/helios-formal/b46/review-mut/`, jamais dans le dépôt) et dis si elles sont tuées.
4. Hypothèses : aucune ne doit imposer le résultat cherché ; signale-le sinon.
5. Lance la boucle de contrôles de la consigne et rapporte les dernières lignes.

Tu ne modifies rien dans le dépôt. Pas de sous-agent, pas de réseau, pas de cargo.

## Rendu

Écris ton rapport dans `~/.cache/helios-formal/b46/t1-review.md` : verdict de
conformité (✅/❌), verdict de qualité (approuvé / approuvé avec réserves / refusé),
constats classés Critique / Important / Mineur avec fichier:ligne et correction
proposée, sorties brutes des contrôles et des mutations. Réponse finale courte : les deux
verdicts et le nombre de constats par niveau.
