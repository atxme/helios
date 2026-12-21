# B47 T2 : relecture indépendante d'EXP-03 et EXP-04

Tu es le relecteur Sonnet indépendant de la tâche T2 de B47 (EXP-03 effet du
changement de PSK, EXP-04 observations anciennes ou retardées ; phase 09). Tu
n'as pas produit ce travail.

## Entrées

- Consigne du producteur (les exigences) : `~/.cache/helios-formal/b47/t2-brief.md`.
- Rapport du producteur : `~/.cache/helios-formal/b47/t2-report.md`.
- Paquet de relecture (log, stat, diff complet **hors** `invalid/`) :
  `~/.cache/helios-formal/b47/t2-review-package.txt`. Les cas invalides se lisent
  dans le worktree.
- Worktree en lecture : `~/helios-wt/formal-b47` (branche `formal-v5/B47`, base
  `8b55c431`, tête `97de5da0`).
- Entrées relues et acceptées : `formal/validation/exp-plan/`, `exp-01/`, `exp-02/`
  (ces deux derniers réexaminés par la tâche 1 de B47).

## Contraintes qui lient le livrable

- `write_scope` : `formal/validation/exp-03/` et `formal/validation/exp-04/` ; rien d'autre.
- EXP-03 : obligations `ETAT-03`, `VIE-09`, livrable « Mesures sur les clés de transport
  et la transition ». EXP-04 : obligations `ETAT-03`, `VIE-06`, livrable « Provenance et
  délais de publication ». Plateformes `PLT-LINUX` et `PLT-WGNT`.
- Aucune cible réelle : `label: protocole`, `verdict: ouverte` ; aucune trace présentée
  comme mesurée ; tout exemple de trace marqué synthétique ; attendus écrits avant exécution.
- Identifiants d'EXP-PLAN repris, pas concurrencés ; manques d'EXP-PLAN déclarés.
- Une contre-épreuve n'est pas créditée de plus que ce qu'elle peut observer.
- `inputs` des résultats : chemins du dépôt seulement ; sources de crates citées avec
  version et sha256 dans le texte ; sources non lues jamais citées comme lues.
- Validateur rc 0, dernière ligne `errors: 0`, au moins aussi exigeant que
  `check_exp_0102.py` sur ce qui s'applique ; chaque règle a un cas invalide.
- Français ; aucun `TODO` ; aucun chemin personnel.

## Ce que tu fais

1. Conformité à la consigne, point par point (✅ / ❌ avec fichier:ligne).
2. Exactitude : vérifie le chemin du code des deux lots contre le code au HEAD (au moins
   12 ancres tirées au hasard, rôle compris) ; vérifie chaque affirmation sur
   `defguard_wireguard_rs-0.12.6`, `netlink-packet-wireguard-0.5.1`, `wireguard-nt-0.5.0`
   (`~/.cargo/registry/src/*/`), dont « `configure_peer`/`remove_peer` vides sous Windows »
   et « wireguard-nt pose toujours REPLACE_PEERS », et recalcule au moins trois sha256 ;
   vérifie que les seuils d'EXP-03 (5 s, 1 s, zéro rupture TCP, 20/20) viennent bien du
   contrat `docs/specification/NEGOCIATION-DE-CLE-V5.md` §12.3 ; échantillonne au moins
   15 identifiants cités (EXP-PLAN, `HYP-*`, `H-*`, `IFC-*`, obligations).
3. Protocoles : attendu avant exécution, contre-épreuves réellement capables d'échouer
   (et dont la portée est dite), reproduction par un tiers, symétrie Linux / Windows et
   différences dites (mode « sur place » propre à la gateway Linux), traitement de
   `INS-11`, `AC-06`, `CK-DRV-LINUX` et de son homologue WireGuard-NT.
4. **Constat de code signalé par le producteur, à vérifier** : selon son rapport, un saut
   d'horloge murale en avant d'au moins 300 s sur l'hôte gateway pourrait faire effacer
   le PSK d'un pair vivant par `due_reclamation` (`InstalledPsk`, chemin de D-16), et la
   gateway traite une valeur de handshake datée du futur comme non fraîche alors qu'Orion
   la compte comme récente. Lis le code au HEAD (`crates/heliosd/`, `crates/aether/`,
   `crates/orion-core/`) et dis si le raisonnement tient (quelle horloge, quelle
   comparaison, quels chemins appellent la récupération), s'il dépend du domaine temporel
   du noyau, et sa gravité. Tu ne modifies rien.
5. Validateur : lis-le ; vérifie qu'il applique les règles annoncées ; vérifie au moins 12
   fichiers `invalid/` des deux lots (refusés pour la raison annoncée) et le contrôle de
   dérive `.md`/`.yaml`. Écris 3 mutations nouvelles sur une copie sous
   `~/.cache/helios-formal/b47/review-mut/t2/`, jamais dans le dépôt ni dans `~/helios`,
   et dis si elles sont tuées. Juge le classement des 28 survivants du producteur
   (échantillon d'au moins 6).
6. Lance la boucle de contrôles de la consigne et rapporte les dernières lignes ; supprime
   tout `__pycache__` que tu crées dans le worktree.

Tu ne modifies rien dans le dépôt ni dans `~/helios`. Pas de sous-agent, pas de réseau,
pas de cargo. Toute commande qui écrit le fait sous `~/.cache/helios-formal/b47/`.

## Rendu

Rapport dans `~/.cache/helios-formal/b47/t2-review.md` : verdict de conformité (✅/❌),
verdict de qualité (approuvé / approuvé avec réserves / refusé), constats classés
Critique / Important / Mineur avec fichier:ligne et correction proposée, avis sur le
constat de code du point 4, sorties brutes des contrôles et des mutations. Réponse finale
courte : les deux verdicts, le nombre de constats par niveau et l'avis sur le point 4.
