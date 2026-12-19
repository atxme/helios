# B61 : revue du classement (avant toute correction)

Tu es le relecteur Sonnet **distinct** du classement des écarts du batch B61
(`FIX-02`, corrections du contrat), campagne de vérification formelle Helios. Le
classement a été fait par la session hôte (`decided_by: hote`, `DEC-20`). Ta revue
valide ou refuse chaque fiche **avant** toute correction (`METHODE.md`, déroulé, point 2).
Rédige en français.

## Entrées

- Méthode (critères) : `formal/governance/corrections/METHODE.md` — « Règle de
  classement », « Escalade obligatoire », « Règle dure ». Lis-la en premier.
- Le classement : `~/.cache/helios-formal/b61/classification.diff` (diff de
  `formal/governance/corrections/fixes.yaml` ; 20 fiches classées, 4 fiches nouvelles :
  `D-55-contrat`, `D-42-contrat`, `D-42-contrat-ancres`, `D-56`).
- Relevés de faits (faits seulement, à revérifier, ne les prends pas pour acquis) :
  `~/.cache/helios-formal/b61/facts-gateway.md`, `~/.cache/helios-formal/b61/facts-orion.md`.
- Sources, au worktree **en lecture seule** `~/helios-wt/fix-formal-lot5` (tête
  `bdb4778e`) : `docs/specification/NEGOCIATION-DE-CLE-V5.md`,
  `docs/specification/ROTATION-CERTIFICATS.md`, `docs/adr/ADR-005-NEGOCIATION-DE-CLE.md`,
  `AGENTS.md` (sections « Key negotiation », « Identity, trust and crypto »),
  `formal/specification/audit/aud-08/AUD-08-*.md`, `formal/governance/CORRECTIONS.md`,
  le code (`crates/**`).

## Ce que tu vérifies, fiche par fiche

1. La disposition suit la règle de classement : `contrat` seulement si le texte se
   contredit, est périmé, exige l'inobservable, ou est ambigu et que l'ADR tranche dans le
   sens du code ; `code` si le contrat est clair et cohérent avec l'ADR et que le code
   s'en écarte. **Biais à traquer** : une fiche `contrat` qui réécrit un texte clair pour
   le faire coller au code.
2. `weakens_guarantee` est juste ; aucune fiche `contrat` n'affaiblit une propriété (règle
   dure) ; chaque déclencheur d'escalade présent a donné `escalade`, et aucune escalade
   n'est abusive.
3. Les clauses citées (lignes au HEAD) disent ce que la `rationale` leur fait dire ; les
   faits de code cités sont exacts (relis le code au HEAD pour au moins les fiches D-01,
   D-05, D-08, D-10, D-16, D-17, D-24, D-26, D-30, D-40, D-56).
4. **D-17** : vérifie au code la condition écrite dans la fiche (retrait puis réadmission
   en moins de 10 s sans passage par la révocation du slot : la réadmission
   réutiliserait-elle l'ancienne baseline, contre §11.1 l. 1553-1554 ?) et dis si la fiche
   doit passer `code+contrat`.
5. La correction décrite pour chaque fiche est réalisable et n'est pas fausse (exemple
   d'erreur passée : une borne inclusive prise pour exclusive).

Tu ne modifies rien dans aucun dépôt ni dans `~/helios`. Pas de sous-agent, pas de réseau,
pas de cargo.

## Rendu

Écris ta revue dans `~/.cache/helios-formal/b61/B61-classement.md`, au format de
`formal/governance/corrections/reviews/B60-classement.md` (en-tête : relecteur, date,
base, fiches relues, références ; puis une section par fiche avec **Verdict** : validé /
validé avec réserves / refusé, constats, changements requis). Termine par un tableau
récapitulatif. N'écris aucun chemin personnel (`/home/<nom>`) : écris `~`.
Réponse finale courte : nombre de fiches validées, validées avec réserves, refusées, et
la liste des refus.
