# B47 T1 : relecture indépendante du réexamen d'EXP-01 et EXP-02 après B61

Tu es le relecteur Sonnet indépendant de la tâche T1 de B47 (réexamen des
protocoles EXP-01 handshake Linux et EXP-02 handshake WireGuard-NT, livrés par
B46, après les corrections de B61). Tu n'as pas produit ce travail.

## Entrées

- Consigne du producteur (les exigences) : `~/.cache/helios-formal/b47/t1-brief.md`.
- Rapport du producteur : `~/.cache/helios-formal/b47/t1-report.md`.
- Paquet de relecture (log, stat, diff complet) : `~/.cache/helios-formal/b47/t1-review-package.txt`.
- Worktree en lecture : `~/helios-wt/formal-b47` (branche `formal-v5/B47`, base `66eac551`, tête `7669f0ac`).
- Corrections de référence : `formal/governance/checkpoints/B61.md`,
  `formal/governance/corrections/fixes.yaml` (D-08, D-12, D-16, D-17, D-56, D-57).

## Contraintes qui lient le livrable

- `write_scope` : `formal/validation/exp-01/` et `formal/validation/exp-02/` ; rien d'autre.
- Obligations des deux lots : `AUT-03`, `ETAT-03` ; livrable « Trace et contrat
  d'observation [Linux|Windows], ordre pose–handshake–confirmation côté Orion ».
- Aucune cible réelle : `label: protocole`, `verdict: ouverte` ; aucune trace présentée
  comme mesurée ; un attendu du code corrigé est écrit avant exécution, jamais déclaré observé.
- `ETAT-03` : instants de pose, de handshake et d'observation distingués.
- Chaque ancre du chemin du code (fichier, ligne, symbole) correspond au code au HEAD,
  et le **rôle** décrit est vrai au HEAD (pas seulement le numéro de ligne).
- Une réserve levée cite la fiche et le commit qui la lèvent ; ce qui reste vrai reste.
- `inputs` des résultats : chemins du dépôt seulement, empreintes au HEAD de la base.
- Tout changement de règle du validateur a son cas invalide et sa mutation consignée.
- Français ; aucun `TODO` ; aucun chemin personnel.

## Ce que tu fais

1. Conformité à la consigne, point par point (✅ / ❌ avec fichier:ligne).
2. Exactitude au regard de B61 : lis le code au HEAD (`crates/orion-core/src/backend/negotiation.rs`,
   `wireguard.rs`, `crates/heliosd/src/key_negotiation/`, `crates/aether/`) et vérifie
   chaque étape réécrite ou ajoutée du chemin du code (CP-10, CP-11 et suivants d'EXP-01,
   homologues d'EXP-02, étapes D-12, `take_pose_reference`, `rekey_and_await_proof`) ;
   vérifie au moins 10 ancres recalées tirées au hasard ; vérifie TPR-08 et TPR-09 contre
   `defguard_wireguard_rs-0.12.6` (`~/.cargo/registry/src/*/`) et recalcule leur sha256.
3. Contre-épreuves : la nouvelle `CE-04` (deux lots) et `CE-02` branche 1 d'EXP-02
   décrivent-elles bien ce que le code corrigé doit produire ? Restent-elles capables
   d'échouer si le code régressait (référence `Unknown` acceptée, référence lue avant la
   pose) ? La symétrie Linux / Windows tient-elle ?
4. Réserves et limites : les réserves levées le sont-elles à bon droit ? Le choix
   `batch: B46` est-il défendable au regard de `PROP-SCHEMA` et `RESULT-HEADER` ? PC-08
   (D-57) est-elle juste ?
5. Validateur : aucune règle n'a changé selon le producteur ; vérifie-le dans le diff et
   vérifie que les 8 fixtures modifiées sont toujours refusées pour la raison qu'elles
   testent. Écris 2 mutations nouvelles du validateur sur une copie sous
   `~/.cache/helios-formal/b47/review-mut/t1/`, jamais dans le dépôt ni dans `~/helios`,
   et dis si elles sont tuées.
6. Lance la boucle de contrôles de la consigne et rapporte les dernières lignes.

Tu ne modifies rien dans le dépôt ni dans `~/helios`. Pas de sous-agent, pas de réseau,
pas de cargo. Toute commande qui écrit le fait sous `~/.cache/helios-formal/b47/`.

## Rendu

Rapport dans `~/.cache/helios-formal/b47/t1-review.md` : verdict de conformité (✅/❌),
verdict de qualité (approuvé / approuvé avec réserves / refusé), constats classés
Critique / Important / Mineur avec fichier:ligne et correction proposée, sorties brutes
des contrôles et des mutations. Réponse finale courte : les deux verdicts et le nombre
de constats par niveau.
