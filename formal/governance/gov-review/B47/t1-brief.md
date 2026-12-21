# B47 tâche 1 : réexamen d'EXP-01 et EXP-02 après B61

Campagne de vérification formelle Helios, phase 09. Tu es le producteur du
réexamen des protocoles `EXP-01` (handshake Linux) et `EXP-02` (handshake
WireGuard-NT), livrés par B46 à `2e6ebf2e` et devenus inexacts depuis la
fusion de B61 (`42ab5f0e`), qui a corrigé le code et le contrat qu'ils citent.
B47 consomme ces protocoles (`EXP-03`, `EXP-04` en dépendent) : selon `DEC-18`
(4), c'est au batch consommateur de les réexaminer, avant de bâtir dessus.

## Cadre

- Worktree : `~/helios-wt/formal-b47`, branche `formal-v5/B47`. Tu commites sur
  cette branche uniquement ; pas de push, pas de merge.
- **Périmètre d'écriture : `formal/validation/exp-01/` et
  `formal/validation/exp-02/` uniquement.** Tu lis `formal/validation/exp-plan/`
  sans le modifier ; tout écart que tu y trouves va dans ton rapport.
- Pas de sous-agent. Pas de cargo, aucun build, aucune exécution sur cible,
  **aucun réseau**. Sources WireGuard : crates locales du registre Cargo
  (`~/.cargo/registry/src/*/` : `defguard_wireguard_rs-0.12.6`,
  `netlink-packet-wireguard-0.5.1`, `wireguard-nt-0.5.0`) ; module noyau et
  pilote WireGuard-NT non lus, ce qu'ils diraient reste « à vérifier ».
- Livrables en **français** ; aucun `TODO` ; aucun chemin personnel
  (`/home/<nom>`) : écrire `~`. Commits en anglais, terminés par
  `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Ce que tu ne peux pas vérifier dans le dépôt est dit tel quel.

## Ce qui a changé (à lire)

- `formal/governance/checkpoints/B61.md` (déroulé, réserves, §4 et §5) et
  `formal/governance/corrections/fixes.yaml`, fiches **D-56** (référence de
  handshake d'Orion établie à la pose : `HandshakeReading {Unknown, Never, At}`,
  `take_pose_reference`, `up`/`rekey_peer` recréent le pair et enregistrent
  `Never`, référence inconnue → échec fermé ; côté gateway, inchangé : la
  référence est lue après la pose et `None` signifie qu'aucun handshake n'est
  enregistré), **D-08** (garde de génération au rollback), **D-16** (expiration
  appliquée après rollback), **D-17** (révocation des pairs retirés), **D-12**
  (confiance du client relue au commit), et la fiche ouverte **D-57**.
- `formal/governance/CORRECTIONS.md` §2 et §4.
- Contrat : `git diff 2e6ebf2e HEAD -- docs/specification/NEGOCIATION-DE-CLE-V5.md`
  (§11.1, §11.2, §13 notamment ; le *watcher* a été retiré du §11.2).
- Code : `git diff 2e6ebf2e HEAD -- crates/orion-core/src/backend/ crates/heliosd/src/key_negotiation/ crates/aether/`.
- Le point de reprise de B46 (`formal/governance/checkpoints/B46.md`, §4) :
  réserves transmises à B61, dont « référence absente prise pour preuve »
  (`CE-04`) et les écarts `IFC-04.c7`/`c12` (`sync_peers`), §11.2 (watcher).

## État de départ

`python3 -I formal/validation/exp-01/check_exp_0102.py` rend `errors: 20`
(toutes `E-08`) : les ancres de ligne du chemin du code ont bougé. Relevé
indicatif du coordinateur pour EXP-01 (à revérifier, pas à recopier) : CP-04
831→968, CP-05 837→974, CP-08 594→603, CP-09 737→777, CP-10 579→625, CP-11
586→617, CP-12 656→678, CP-13 620→601, CP-15 1247→1255, CP-16 1046→1056 ;
EXP-02 : CP-02 à 08, 10, 11, 12.

## Ce que tu fais

1. **Relis le chemin du code** des deux lots au SHA courant et recale chaque
   ancre (fichier, ligne, symbole). Ne te contente pas de déplacer les numéros :
   si le rôle décrit d'une étape n'est plus vrai, réécris-le. En particulier
   les étapes qui décrivent la lecture de la référence d'Orion « avant `up` » ou
   `reference.is_none_or` (CP-10 et CP-11 d'EXP-01, leurs homologues dans
   EXP-02) : la référence est désormais établie à la pose. Ajoute une étape si le
   nouveau chemin en a une (prise de la référence à la pose, échec fermé sur
   référence inconnue), retire celle qui n'existe plus.
2. **Contrat d'observation, protocole, contre-épreuves** : mets à jour ce que
   B61 a changé. `CE-04` (handshake antérieur sur interface déjà montée) avait
   été conçue pour exposer une fausse preuve ; dis maintenant ce que le code
   corrigé doit produire (attendu écrit avant exécution), sans le déclarer
   observé. Vérifie les étapes de rollback et de commit au regard de D-08, D-16,
   D-17, D-12 si les protocoles les citent.
3. **Ce qui reste ouvert, Limites, manques d'EXP-PLAN** : retire ce que B61 a
   levé, en citant la fiche et le commit ; garde ce qui reste vrai ; ajoute D-57
   si elle touche l'observation (à toi de dire si oui, avec la raison).
4. **Résultats** : `result-EXP-01.yaml` et `result-EXP-02.yaml` repassent au
   SHA courant de la branche (`repo_sha`), entrées ré-épinglées aux blobs
   courants, `batch` reste `B46` pour le livrable d'origine **ou** passe à
   `B47` : choisis selon `PROP-SCHEMA` et justifie. En-têtes `.md` cohérents
   (révision, sources). `label: protocole`, `verdict: ouverte` inchangés ;
   `reviewer: à désigner` reste (validateurs, `B46.md` §3 point 11).
5. **Validateur** : `check_exp_0102.py` ne change que si une règle doit suivre
   le nouveau chemin ; tout changement de règle a son cas invalide sous
   `invalid/` et ta mutation de validateur (copie **hors dépôt**, sous
   `~/.cache/helios-formal/b47/mut-t1/`) est consignée avec son score.

Après ton commit, lance `python3 -I formal/results/ind-01/import_results.py`
seulement pour voir si `check_ind01.py` passe ; **ne commite pas**
`tracking.yaml` ni `SUIVI.md` (`git checkout -- formal/results/ind-01/` après
lecture) ; le coordinateur régénère.

## Contrôles avant de rendre

```sh
for f in $(find formal -name 'check_*.py') formal/governance/tools-pin/validate_registry.py; do python3 -I $f | tail -1; done
```

Tous `errors: 0` (sauf `check_ind01.py`, voir ci-dessus). Supprime tout
`__pycache__`. `git status` propre hors `formal/results/ind-01/` restauré.

## Rapport

Rapport complet dans `~/.cache/helios-formal/b47/t1-report.md` : étapes du
chemin du code recalées, réécrites, ajoutées, retirées (avec ancres avant et
après) ; changements du protocole et des contre-épreuves ; réserves levées et
gardées ; choix pour `batch` et `repo_sha` ; validateur et mutations ;
écarts trouvés hors de ton périmètre (EXP-PLAN, contrat, code). Réponse finale
courte : statut (DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits,
une ligne de contrôles, préoccupations.
