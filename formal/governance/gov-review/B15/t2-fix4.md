# B15 tâche 2, PROP-IDE : ronde de correction 4

Coordination : Fable, 2026-12-23. FIX_BASE : `482fdda0` (tête de `formal-v5/B15`).
Relecture à lever : `t2-rereview-3.md`. Cadre : `common.md`, avec trois
changements pour cette machine :

- worktree `~/helios-wt/B15` (branche `formal-v5/B15`) ; les pièces de
  `gov-review/B15/` se lisent dans `~/helios` (branche dédiée), en lecture seule ;
- tous les validateurs : `bash ~/helios/formal/governance/gov-review/B15/outils/check-all.sh ~/helios-wt/B15` ;
  `check_challenge.py` et les trois validateurs `EXP` sont rouges ici pour une
  raison d’environnement (Tamarin et sources Cargo absents) : ne pas en tenir compte ;
- `cargo`, Tamarin et TLC ne sont pas disponibles ; aucun n’est requis.

Fichiers permis : `formal/properties/prop-ide/**`, et dans
`formal/properties/prop-fra/` seulement `check_props.py` et les listes
`conventions` de `prop-fra.yaml` (aucun énoncé FRA ne change ;
`check_props.py` de PROP-FRA reste à 0 erreur).

## Brouillon existant

`origin/formal-v5/B15-ronde4-wip` (`85e7c7bd`) : travail interrompu, **non relu**,
`check_ide.py` à 15 erreurs, 19 énoncés changés. C’est un brouillon : lis son
diff (`git diff 482fdda0 origin/formal-v5/B15-ronde4-wip`), reprends ce qui
répond aux trois constats ci-dessous et que tu as revérifié toi-même, laisse le
reste. Tout énoncé changé hors des trois constats (le brouillon change
IDE-01-P06 : révocation jugée à la résolution de l’empreinte et non à
l’ouverture du canal) n’entre que s’il est **nécessaire** à l’un d’eux ou s’il
corrige une fausseté que tu démontres par une trace fidèle au code ; il est
alors listé à part dans le rapport, avec sa révision SG-7.

## À corriger

1. **C-R2-1 (critique)** : IDE-01-P08, P09, IDE-03-P10, P12, P13, P14.
   Orion lit l’état de confiance **une fois par tentative**, avant toute
   connexion (`orion-core/src/key_negotiation.rs`, lecture de `gateway_trust`,
   puis `prepare` : la seconde cible part sur une nouvelle connexion avec le même
   instantané ; relis ces lignes au SHA courant, elles ont pu bouger). Retirer
   l’argument `connection`. `OrionTrustStateRead` porte un identifiant de
   tentative **unique** (pas `attempt_no`, qui recommence à chaque séquence), et
   chaque connexion est reliée à sa tentative par une fonction `att(s)` :
   `OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ Q`.
   - `att` a son entrée complète (arité, sens, événement dont elle dépend) ;
     l’unicité de l’identifiant est énoncée, pas supposée en silence.
   - Trois traces à l’évaluateur, gardées comme cas : deux connexions d’une
     même tentative (première refusée, seconde acceptée) : vrai ; instantané
     d’une tentative précédente réutilisé : faux ; deux tentatives concurrentes
     du même profil : vrai.
   - L’ajout de l’argument à l’événement est une transmission vers
     `SPEC-EVENTS` (`event_additions`) et une révision SG-7 à faire approuver.
2. **I-R3-1 (important)** : `H-RELOAD-SER`. Rédaction : « aucune opération
   **autre que ce rechargement** ne modifie les attributions entre les deux
   instantanés ». L’inscrire comme hypothèse **proposée** (elle n’est pas un
   fait du contrat : le §11.1 ne donne qu’un sérialiseur par pair), la mettre
   dans le champ `hypotheses` d’IDE-02-P06, retirer la référence à HC-09 si
   elle ne s’applique pas. L’hypothèse ne doit pas impliquer la conclusion :
   montre une trace où l’hypothèse tient et où IDE-02-P06 est fausse
   (rechargement fautif qui applique une partie de ses ajouts).
3. **m-R3-1 (mineur)** : IDE-03-E04. Refaire la trace avec **deux connexions
   d’une même tentative** et des instantanés identiques tant qu’aucun
   `OrionTrustStateUpdated` n’a lieu.
4. **Écarts à mettre à jour** (section des écarts du registre et du `.md`) :
   D-62 est corrigée (`main` `1814ac45`, branche dédiée `ca553795`) ; l’écart
   sur l’encodage signé du §8 est clos par D-60, qui a corrigé le contrat
   (`1c2d9f09`, `71548d0d`). Ces deux commits ne sont pas dans `formal-v5/B15` :
   lis-les par `git show`, ne fusionne rien. Numéros de fiches en vigueur :
   D-63 registre illisible, D-64 réponse `protocol` après authentification,
   D-65 durée de 825 jours, D-66 feuille auto-signée, D-67 clé non canonique.

## Règles de la ronde

- Refaire à la main la recherche de la trace fidèle la plus courte pour
  **chaque** énoncé changé, et évaluer chaque atteignabilité changée contre
  chaque propriété.
- Un test de mutation ne vaut que sur un arbre déjà à 0 erreur : vérifie
  `check_ide.py` et `check_props.py` à 0 **avant** de lancer les mutations.
- Le `.md` est engendré ou contrôlé par le script : ne le retouche pas à la main.
- Commits à chemins explicites sur `formal-v5/B15`, message en anglais. Pas de
  push, pas de fusion.

Rapport : section « Fix round 4 » de `t2-report.md`, écrite dans le fichier
que la session t’indique, hors du worktree (le coordinateur la range) : une ligne par constat, la liste exacte des
énoncés changés avec l’ancien et le nouveau texte, les révisions SG-7, ce qui
n’a pas été vérifié. Réponse finale : SHA des commits, comptes de
`check_ide.py` et `check_props.py`, énoncés changés hors des trois constats.
