# B61 (FIX-02) : seconde revue, ronde de correction 1

Plage `ed815262..e7ba85a8` (8 commits), diff seul. Fichiers : `NEGOCIATION-DE-CLE-V5.md` (V5) et `ROTATION-CERTIFICATS.md` (ROT). Lecture seule.

## Verdicts

| Constat | Verdict |
| --- | --- |
| I-1 (D-12) | ADDRESSED |
| I-2 (D-56) | ADDRESSED (un mineur de formulation, N-1) |
| M-1 (D-26) | ADDRESSED |
| M-2 (D-10, §5) | ADDRESSED |
| M-3 (D-30, préambule) | ADDRESSED |
| M-5 (D-17) | ADDRESSED |
| M-4 (rewrap) | ADDRESSED, sans changement de mots |
| Ancre `#113-rollback` | Résolue |

Décompte des nouveaux constats : Critique 0, Important 0, Mineur 1.

## Preuves

**I-1.** Le §11.2 place maintenant la relecture de confiance en tête de l'étape 4 : étape 2 = signature, challenge, transaction ; étape 3 = attente de la preuve de handshake ; étape 4 = relecture (validité, révocation, épingles et ancres), puis élévation et persistance du plancher. Elle suit donc la preuve et précède tout effet durable. Renvois : §3.4 (V5 l. 556) dit « étape 4 » ; le paragraphe du §11.2 (l. 1719) dit « relue à l'étape 4 ci-dessus, après l'attente de la preuve ... immédiatement avant tout effet durable » ; §3.3 (l. 498-499) renvoie au §11.2 sans numéro, donc exact. La liste des causes de rollback du §11.3 (l. 1762) couvre déjà « la confiance du client ne tient plus au commit ». « Tout échec avant que l'étape 5 ait produit une signature » englobe l'étape 4 : l'échec de relecture reste un rollback conditionnel. Un `grep` ne trouve plus aucun renvoi « étape 2 » lié à la confiance. Aucun affaiblissement : la relecture est plus tardive, donc plus proche du commit, et la décision « relire au commit » est tenue.

**I-2.** Le texte (l. 1701-1709) dit : lue « une fois le pair fixé avec le PSK candidat posé » ; un pair déjà fixé avec l'ancien PSK « ne suffit pas : tant que le candidat n'est pas posé, la référence est inconnue » ; une référence inconnue fait échouer la preuve. §13 étape 8 (l. 2517-2518) est aligné (« relevée une fois le pair fixé avec le candidat posé »).

Question posée, la phrase peut-elle faire échouer tout renouvellement ? Non. La formule est temporelle (« tant que le candidat n'est pas posé »), pas permanente. Le renouvellement installe le profil temporaire sans démonter l'adaptateur (§13 étape 8) ; une fois ce profil posé, la référence est lue et devient une valeur déterminée (soit « aucun handshake », soit la valeur du dernier handshake, ancienne session comprise). La preuve exige une valeur strictement postérieure : un handshake de l'ancien PSK ne peut pas la dépasser après la lecture. Un handshake fait avec le candidat entre la pose et la lecture ferait un faux négatif, donc un rollback sûr, pas un faux positif. Le renouvellement n'échoue donc que si l'implémentation lit la référence avant la pose du candidat (ce que le contrat interdit désormais). Le résumé du producteur (« laisse la référence inconnue ») est une abréviation correcte, mais il faut lire « jusqu'à la pose ».

**M-1.** « ni pose, ni commit — et le journal nomme la cause » (l. 1782) ; « ni récupération » retiré. Les sorties listées (retrait suivi de réadmission, redémarrage) sont inchangées.

**M-2.** Ordre du §5, point 3 : « consommer le challenge à la lecture de la première requête, puis authentifier l'identité applicative », cohérent avec la règle 5 du §6.1 et avec §13 étape 4.

**M-3.** Les deux endroits du préambule sont alignés : « une fois l'installation du candidat tentée » et « dès que l'installation est tentée ». Cohérent avec §4.5 et §11.3.

**M-5.** Priorité 1 du §11.1 : « la génération a été incrémentée, et la garde de la priorité 5 en fait un no-op ». La priorité 5 existe dans la liste ; renvoi cohérent.

**M-4 (rewrap, `e7ba85a8`).** Comparaison `git diff -w --word-diff` entre `5547b146` et `e7ba85a8` : aucun mot ajouté, retiré ni modifié. Seule différence de lecture : un `>` de continuation dans le préambule (citation), neutre. Les sections touchées (§11.1, §11.2, §11.4, §13 étape 7, ROT récupération) conservent leur texte.

**Ancre.** `#113-causes-de-rollback` correspond à `### 11.3 Causes de rollback` (V5 l. 1747). Elle est aussi utilisée à l'identique au §11.4 (l. 1800). Plus aucune occurrence de `#113-rollback` dans `docs/`.

## Nouveaux constats

- **N-1 (Mineur), V5 l. 1708-1710.** La phrase finale de la liste « Aucun handshake », pair fixé et aucune valeur enregistrée, admet le premier handshake non nul » dit « pair fixé » sans « avec le candidat posé ». Prise seule, elle pourrait se lire comme admettant ce cas dès un pair fixé avec l'ancien PSK. Le contexte (début de la puce) lève l'ambiguïté, mais il suffirait d'écrire « pair fixé avec le candidat posé ». La mise en page de cette puce est de plus irrégulière (retour à la ligne court après « Aucun » et « handshake »), laissée par le correctif I-2 sans rewrap.

## Observations hors périmètre

- §11.2 étape 3 : « avant la réponse au client » côtoie une attente du handshake qui suit la réponse ; formulation antérieure à ce diff, déjà présente avant la ronde.
- L'intervalle résiduel entre la relecture (étape 4) et la signature (étape 5) est irréductible (le plancher doit être persisté entre les deux) ; il est étroit et le contrat ne prétend pas l'éliminer.
- `check_ind01.py` reste à `errors: 2` (signalé par le producteur, indépendant de ces fichiers) : non vérifié ici (pas d'exécution).
