# B61 : relevé des faits avant classement (lecture seule)

Campagne de vérification formelle Helios, batch B61 (`FIX-02`, corrections du contrat).
Tu relèves des **faits** pour que la session hôte classe des écarts (`DEC-20`). Tu ne
classes pas : tu peux dire quels faits pèsent pour ou contre chaque catégorie de la
règle de classement, mais la décision n'est pas la tienne. Rédige en français.

## Cadre

- Worktree en **lecture seule** : `~/helios-wt/fix-formal-lot5` (branche
  `fix/formal-lot5`, tête `bdb4778e`). Tu ne modifies rien dans aucun dépôt ni dans
  `~/helios`. Tu écris uniquement ton fichier de sortie sous `~/.cache/helios-formal/b61/`.
- Pas de sous-agent, pas de réseau, pas de cargo, aucun build.
- Numéros de ligne : ceux de la tête `bdb4778e`. Cite `fichier:ligne` pour chaque fait.
  Ce que tu ne peux pas vérifier est écrit « à vérifier ».

## Sources

- Méthode : `formal/governance/corrections/METHODE.md` (« Règle de classement »,
  « Escalade obligatoire », « Règle dure »). Lis-la en premier.
- Fiches : `formal/governance/corrections/fixes.yaml` (champ `proposition` : piste de
  l'hôte **non relue**, à confronter, pas à reprendre).
- Écarts d'origine : `formal/specification/audit/aud-08/AUD-08-gateway.md` et
  `AUD-08-orion.md` (section de chaque `D-xx`) ; cartes `code-map-*.yaml`.
- Corrections déjà faites qui touchent ces zones : `formal/governance/CORRECTIONS.md`
  (§2 et §4) et les fiches `fusionne` de `fixes.yaml` (D-03, D-32, D-39, D-37, D-42,
  D-55, etc.). Le code a changé depuis l'audit (base `fced071d`) : **relis le code au
  HEAD**, ne te fie pas à l'audit pour l'état actuel.
- Contrat : `docs/specification/NEGOCIATION-DE-CLE-V5.md` (et `ROTATION-CERTIFICATS.md`
  si une clause y renvoie). ADR : `docs/adr/ADR-005-NEGOCIATION-DE-CLE.md` et ses
  amendements. `AGENTS.md` racine, sections « Key negotiation » et « Identity, trust and
  crypto ».
- Code : `crates/**` (gateway : heliosd et crates de négociation ; Orion : `apps/orion`
  et crates clientes).

## Pour chaque écart, une section avec

1. **Énoncé de l'audit** : ce que dit `AUD-08` (citation courte, fichier:ligne),
   nature notée.
2. **Contrat actuel** : clauses concernées au HEAD, citées avec lignes ; le texte
   se contredit-il (où), est-il périmé par un amendement (lequel), exige-t-il une chose
   inobservable par l'implémentation, est-il ambigu (quelles deux lectures) ?
3. **ADR** : ce que l'ADR-005 et ses amendements tranchent sur ce point (ou « rien »).
4. **Code actuel** : ce que fait le code au HEAD (fichier:ligne), et si une correction
   déjà fusionnée a changé la donne (fiche, commit).
5. **Faits pour le classement** : lesquels plaident pour `contrat`, `code`,
   `code+contrat`, `sans_objet`/`pas_un_ecart`, et lesquels déclenchent l'**escalade**
   (garantie de sécurité ou propriété du §17 affaiblie ; invariant ADR-005 ou sections
   d'`AGENTS.md` ; format sur le fil ou compatibilité ; deux lectures plausibles avec
   impact sécurité). Dis si une correction de contrat qui « colle au code »
   affaiblirait une propriété.
6. **Proposition de l'hôte** : est-elle exacte au regard des faits (oui / non / en
   partie, pourquoi) ?
7. **Clauses et code à citer** dans la fiche (`clauses: ['§x.y:l1-l2']`, fichiers).

Termine par un tableau récapitulatif (écart, faits dominants, déclencheur d'escalade
oui/non, proposition exacte oui/non/en partie).

## Rendu

Fichier de sortie indiqué dans ta mission. Réponse finale courte : nombre d'écarts
relevés, ceux où un déclencheur d'escalade est présent, ceux où la proposition de l'hôte
est fausse.
