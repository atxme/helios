# B46 T2 : relecture indépendante d'EXP-01 et EXP-02

Tu es le relecteur Sonnet indépendant de la tâche T2 (EXP-01 handshake Linux, EXP-02
handshake WireGuard-NT ; batch B46, phase 09). Tu n'as pas produit ce travail.

## Entrées

- Consigne du producteur (les exigences) : `~/.cache/helios-formal/b46/t2-brief.md`.
- Rapport du producteur : `~/.cache/helios-formal/b46/t2-report.md`.
- Paquet de relecture (log, stat, diff complet) : `~/.cache/helios-formal/b46/t2-review-package.txt`.
- Worktree en lecture : `~/helios-wt/formal-b46` (branche `formal-v5/B46`).
- Cadre commun relu et accepté : `formal/validation/exp-plan/` (EXP-PLAN.md, exp-plan.yaml).

## Contraintes qui lient le livrable

- `write_scope` : `formal/validation/exp-01/` et `formal/validation/exp-02/` ; rien d'autre.
- Obligations des deux lots : `AUT-03`, `ETAT-03` (TASK-REGISTRY) ; livrable « Trace et
  contrat d'observation [Linux|Windows], ordre pose–handshake–confirmation côté Orion ».
- Aucune cible réelle : `label: protocole`, `verdict: ouverte` ; aucune trace présentée
  comme mesurée ; tout exemple de trace marqué synthétique.
- `ETAT-03` : instants de pose, de handshake et d'observation distingués.
- Identifiants d'EXP-PLAN repris, pas concurrencés ; manques d'EXP-PLAN signalés.
- `inputs` des résultats : chemins du dépôt seulement ; sources de crates citées avec
  version et sha256 dans le texte.
- Validateur rc 0, dernière ligne `errors: 0`, contrôlant au minimum les quatre règles
  de la consigne (§ « Ce que tu produis », point 4).
- Français ; aucun `TODO` ; aucun chemin personnel.

## Ce que tu fais

1. Conformité à la consigne, point par point (✅ / ❌ avec fichier:ligne).
2. Exactitude : vérifie le chemin dans le code (pose de PSK, handshake, confirmation,
   côté gateway et côté Orion) contre le code au HEAD ; vérifie chaque affirmation sur
   `defguard_wireguard_rs-0.12.6`, `netlink-packet-wireguard-0.5.1`, `wireguard-nt-0.5.0`
   (`~/.cargo/registry/src/*/`) et recalcule au moins trois sha256 ; échantillonne au moins
   15 identifiants cités.
3. Protocoles : l'attendu est-il écrit avant exécution, la contre-épreuve réellement
   capable d'échouer, la reproduction par un tiers possible ? La symétrie Linux/Windows
   tient-elle, et les différences (résolution, unité, absence de `configure_peer` sous
   Windows, etc.) sont-elles dites ?
4. Validateur : lis-le ; vérifie qu'il applique les quatre règles ; vérifie au moins
   10 fichiers `invalid/` (refusés pour la raison annoncée). Écris toi-même 3 mutations
   nouvelles sur une copie sous `~/.cache/helios-formal/b46/review-mut/t2/`, jamais dans
   le dépôt ni dans `~/helios`, et dis si elles sont tuées.
5. Lance la boucle de contrôles de la consigne et rapporte les dernières lignes.

Tu ne modifies rien dans le dépôt ni dans `~/helios`. Pas de sous-agent, pas de réseau,
pas de cargo. Toute commande qui écrit le fait sous `~/.cache/helios-formal/b46/`.

## Rendu

Rapport dans `~/.cache/helios-formal/b46/t2-review.md` : verdict de conformité (✅/❌),
verdict de qualité (approuvé / approuvé avec réserves / refusé), constats classés
Critique / Important / Mineur avec fichier:ligne et correction proposée, sorties brutes
des contrôles et des mutations. Réponse finale courte : les deux verdicts et le nombre
de constats par niveau.
