# B47 T3 : relecture indépendante d'EXP-05

Tu es le relecteur Sonnet indépendant de la tâche T3 de B47 (EXP-05 « Annulation
après effet backend », phase 09). Tu n'as pas produit ce travail.

## Entrées

- Consigne du producteur (les exigences) : `~/.cache/helios-formal/b47/t3-brief.md`.
- Rapport du producteur : `~/.cache/helios-formal/b47/t3-report.md`.
- Paquet de relecture (log, stat, diff complet **hors** `invalid/`) :
  `~/.cache/helios-formal/b47/t3-review-package.txt`. Les cas invalides se lisent
  dans le worktree.
- Worktree en lecture : `~/helios-wt/formal-b47` (branche `formal-v5/B47`, commit
  `2866edd3` ; base de T3 `97de5da0`, mais le paquet est calculé depuis `7c801eed`
  car ce commit de T2 est intercalé et ne touche que exp-03/exp-04).
- Entrées relues et acceptées : `formal/validation/exp-plan/`, `exp-01/`, `exp-02/`.
  `exp-03/` et `exp-04/` sont en relecture de leur côté : sers-t'en pour la cohérence
  des conventions, pas comme référence acceptée.

## Contraintes qui lient le livrable

- `write_scope` : `formal/validation/exp-05/` ; rien d'autre (vérifie que le commit
  ne touche rien hors de ce dossier).
- EXP-05 : obligations `ETAT-02`, `ETAT-05` ; livrable « Traces d'interruption et
  d'acquittement » ; `IFC-04`, `IFC-11`, `IFC-04.c11`, `IFC-11.c6` ; `HYP-18` ;
  plateforme `PLT-LINUX` seule, raison dite.
- Aucune cible réelle : `label: protocole`, `verdict: ouverte`, `reviewer: à désigner` ;
  aucune trace présentée comme mesurée ; tout exemple de trace marqué synthétique ;
  attendus écrits avant exécution.
- Identifiants d'EXP-PLAN repris, pas concurrencés ; manques d'EXP-PLAN déclarés.
- Une contre-épreuve n'est pas créditée de plus que ce qu'elle peut observer.
- `inputs` des résultats : chemins du dépôt seulement ; sources de crates citées avec
  version et sha256 ; sources non lues jamais citées comme lues.
- Validateur rc 0, dernière ligne `errors: 0`, au moins aussi exigeant que
  `check_exp_0102.py` sur ce qui s'applique ; chaque règle a un cas invalide ; une règle
  régénère chaque `.md` depuis son `.yaml` avec le générateur commité et échoue sur
  toute différence.
- Français ; aucun `TODO` ; aucun chemin personnel (`/home/<nom>`).

## Ce que tu fais

1. Conformité à la consigne, point par point (✅ / ❌ avec fichier:ligne).
2. Exactitude : vérifie le chemin du code contre le code au HEAD (au moins 12 ancres
   tirées au hasard, rôle compris : `crates/heliosd/`, `crates/aether*/`,
   `crates/helios-wireguard/`) ; vérifie chaque affirmation sur
   `defguard_wireguard_rs-0.12.6` et `netlink-packet-wireguard-0.5.1`
   (`~/.cargo/registry/src/*/`) et recalcule au moins trois sha256 ; vérifie ce qui est
   dit des fiches D-08, D-12, D-16, D-17 et D-57 contre
   `formal/governance/corrections/fixes.yaml` et le code (noms de tests existants) ;
   échantillonne au moins 15 identifiants cités.
3. Protocoles : attendu avant exécution ; fenêtres d'annulation W1..W5 réellement
   atteignables par l'injecteur proposé (strace, retard/erreur sur netlink) et ce qui
   reste « à vérifier sur cible » ; contre-épreuves capables d'échouer, portée dite
   (notamment E-28 : ce que le contre-test de génération peut ou non distinguer) ;
   reproduction par un tiers ; traitement de `HYP-18` et du plafond de 90 s.
4. **Constats signalés par le producteur, à vérifier dans le code au HEAD** (tu ne
   modifies rien) :
   a. le contrat dit que le backend restaure son propre état, mais sur erreur de
      `configure_peer` le code ne restaurerait que le PSK en mémoire (pas de seconde
      écriture) — le raisonnement tient-il, quelle clause du contrat, quel écart exact,
      gravité ;
   b. la ligne de journal « rolled back: restored » serait émise avant la restauration
      et même quand celle-ci est sans effet — tient-il, conséquence pour l'observation ;
   c. IFC-04.c12 périmée (sync_peers) — confirme ou infirme.
5. Validateur : lis-le ; vérifie qu'il applique les règles annoncées ; vérifie au moins
   12 fichiers `invalid/` (refusés pour la raison annoncée) et la règle E-31 de
   régénération. Écris 3 mutations nouvelles sur une copie sous
   `~/.cache/helios-formal/b47/review-mut/t3/`, jamais dans le dépôt ni dans `~/helios`,
   et dis si elles sont tuées. Le score de mutation du producteur (923/994, 92,9 %) est
   plus bas que celui de T2 (96,8 %) : juge le classement des 71 survivants
   (`~/.cache/helios-formal/b47/mut-t3/run1.txt`, échantillon d'au moins 8) et dis
   lesquels sont tuables par un cas invalide.
6. Lance `for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done`
   depuis la racine du worktree et rapporte les dernières lignes (`check_ind01` à
   `errors: 2` est attendu) ; supprime tout `__pycache__` que tu crées dans le worktree.

Tu ne modifies rien dans le dépôt ni dans `~/helios`. Pas de sous-agent, pas de réseau,
pas de cargo. Toute commande qui écrit le fait sous `~/.cache/helios-formal/b47/`.

## Rendu

Rapport dans `~/.cache/helios-formal/b47/t3-review.md` : verdict de conformité (✅/❌),
verdict de qualité (approuvé / approuvé avec réserves / refusé), constats classés
Critique / Important / Mineur avec fichier:ligne et correction proposée, avis sur les
constats du point 4, sorties brutes des contrôles et des mutations. Réponse finale
courte : les deux verdicts, le nombre de constats par niveau et l'avis sur le point 4.
