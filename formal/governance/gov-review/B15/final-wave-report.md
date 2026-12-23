# B15, vague finale : rapport du producteur

Branche `formal-v5/B15`, worktree `~/helios-wt/B15`, de `93e54277` à `84a6f855`. Arbre propre, rien de poussé ni de fusionné.

## 1. Commits

| SHA | Objet |
| --- | --- |
| `10a5735d` | m-R4-1 : IDE-03-P16 cite IDE-03-E02, renforcée par deux débuts de tentative |
| `673765a0` | m-R4-2 : R-06, FIL-02, AUT-01-P20 et P21 alignés sur le §8 corrigé par D-60 |
| `ca0bf6ac` | X-27 : destinataire autre que le lot, `conditions_result` vrai (mutation M3) |
| `2653fe41` | cas REG-R4e (lecture après l'événement, mutation M6) et cas invalides X-27 |
| `dfed6610` | X-17 à X-25 obligatoires ; X-25 exige un antécédent atteint (point 5 et M-4) |
| `76e593dc` | PROP-FRA : M-1 à M-5 |
| `034c8fbe` | PROP-IDE : étages recopiés (Y-05), `never_reached`, deux cas invalides |
| `8e73c8b1` | une lecture par tentative dans les traces ; AUT-03-P08 sous reconnexion concurrente |
| `959692c6` | X-27 : garde de circularité (mutation M2) |
| `84a6f855` | cas invalides de la garde de circularité |

## 2. Comptes (arbre `84a6f855`)

- `check_ide.py` : 121 élémentaires, 28 atteignabilités, 67 cas invalides tous détectés, 49 cas de régression, erreurs 0.
- `check_props.py` : 27 élémentaires, 16 atteignabilités, 23 cas de rejeu, 110 cas invalides tous détectés, erreurs 0.
- `check-all.sh` : tout à 0 sauf `check_ind01.py` (2, attendu) et les trois validateurs EXP (3, 15, 7, environnement).
- Les deux validateurs étaient à 0 sur `93e54277` avant toute mutation, et à 0 sur l'arbre de travail avant chaque série de mutants.

## 3. Énoncés changés

Trois énoncés formels changent. Aucun autre énoncé de PROP-IDE ni de PROP-FRA n'est touché.

### IDE-03-E02 (m-R4-1)

- ancien : `∃ g,p,s,s2,c,c2,t,t2,m,tgt,tgt2,ts,ts2,req,req2,fp,fp2,sd,sd2,gn,gn2,fl,ka,re,act,ca,act2,pr,i,i2,a,z,q,j,k,k2. honnete(p) ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ ClientGenerationCommitted(p,gn2,ca)@z ∧ ClientGenerationAdmissionActivated(p,gn2,act)@a ∧ OrionGenerationSwitched(pr,gn2,act2)@q ∧ ChannelAuthenticatedAtGateway(s2,fp2,sd2)@k2 ∧ RequestAccepted(g,p,s2,c2,t2,m;tgt2,ts2,req2)@i2 ∧ wgkey(pr) = p ∧ gn ≠ gn2 ∧ z < a ∧ i < a ∧ a < i2 ∧ z < q`
- nouveau : le même, avec `r0,n0,a1,a2,y1,y2` quantifiés en plus et la fin `… ∧ z < q ∧ OrionNegotiationStarted(pr,r0,n0;a1)@y1 ∧ OrionNegotiationStarted(pr,r0,n0;a2)@y2 ∧ a1 ≠ a2`

IDE-03-P16 (énoncé inchangé) cite maintenant `[IDE-03-E02]`. À l'évaluateur : E02 vraie sur sa trace (débuts `(pr1,connect,1;a_s1)` et `(pr1,connect,1;a_s4)`), P16 vraie dessus ; E02 fausse avec une seule tentative ; identifiant réutilisé par la seconde tentative : E02 fausse et P16 fausse. Sur IDE-03-E04 (un seul début) P16 n'était vraie qu'avec `i = j`.

### FRA-04-P01 (M-5)

- ancien : `∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ ∃ now,k. ClockRead(gateway,wall,now,freshness(s))@k ∧ k < i ∧ |now - ts| ≤ 30`
- nouveau : `∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ ts = ts_of(req) ∧ ∃ now,k. ClockRead(gateway,wall,now,freshness(s))@k ∧ k < i ∧ |now - ts| ≤ 30`

Vrai sur toutes les traces du registre (20 portent une acceptation). Faux sur l'implémentation visée (horodatage contrôlé autre que celui de la requête signée) : cas `INV-X24-ts` (PT-FAULT-01 avec `ts_of(r1) = 1001`), que l'ancien énoncé laissait passer (mutant mG).

### AUT-03-P08 (réserve 6)

- ancien : `∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k`
- nouveau : `∀ t,i,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),retry,n2;na)@k ∧ i < k ∧ n2 = attempt_of(t) + 1 ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k`

Réexamen sous deux tentatives concurrentes : l'ancien énoncé était faux sur une trace fidèle. `VpnController::connect` appelle `abort_task`, qui fait `handle.abort()` sans attendre la fin de la tâche (`controller.rs`, l. 1278-1287), puis lance une nouvelle boucle. Le début de cette boucle (raison `connect`) peut tomber entre l'expiration de l'attente et l'enregistrement de l'échec de la tentative interrompue.

| Trace | ancien | nouveau |
| --- | --- | --- |
| fidèle : expiration, échec, tentative suivante | vrai | vrai |
| fidèle : reconnexion entre l'expiration et l'échec | **faux** | vrai |
| reconnexion, la tentative interrompue n'enregistre rien | **faux** | vrai |
| fidèle : reconnexion, puis la nouvelle boucle échoue et réessaie | **faux** | vrai |
| fidèle : commit vérifié avant l'expiration | vrai | vrai |
| fautive : tentative suivante de la boucle sans échec | faux | faux |
| fautive : échec enregistré avant l'expiration seulement | faux | faux |
| fautive : échec enregistré après la tentative suivante | faux | faux |
| fautive : échec d'un autre numéro | faux | faux |

Quatre cas de régression (REG-R5a à REG-R5d) et trois cas invalides (INV-Y06-R5a, R5b, R5d) le tiennent. Le littéral `retry` est ajouté aux conventions.

## 4. Point par point

1. **m-R4-1** : fait, voir §3.
2. **m-R4-2** : R-06 réécrite ; paraphrases de FIL-02-P04, P05, P06, P10, P11, AUT-01-P20, P21 et rubriques Rust de FIL-02-P03 à P06, AUT-01-P20, P21, IDE-04-P09 alignées sur `text_key` / `text_hash` (certificat PQ, requête, réponse) et 32 octets décodés (libération, invitation, demande d'enrôlement), en nommant `1c2d9f09` et `71548d0d`. Aucun énoncé formel ne change : ils portent sur l'injectivité et la dépendance aux champs, pas sur la forme des octets. Rien n'est fusionné ; les clauses restent des paraphrases, parce que X-22 compare au contrat de la branche, antérieur à D-60.
3. **Mutations non détectées** :
   - M6 (`j < i` retiré) : vrai trou. Six cas REG-R4e (une tentative dont la seule lecture suit l'événement) et `INV-Y06-R4e`. Le mutant M6 est maintenant détecté (Y-06).
   - M3 (destinataire = le lot, `conditions_result: false`) : vrai trou. X-27 refuse les deux ; cas `INV-X27h`, `INV-X27i`.
   - M2 (hypothèse égale à la conclusion) : trou partiel. X-27 exige `circularity` et refuse un énoncé d'hypothèse qui reprend mot pour mot l'énoncé, la conclusion ou le résumé d'une fiche qui la cite ; cas `INV-X27j`, `k`, `l`. Une reformulation de la conclusion n'est pas jugeable par la machine : cela reste à SG-7.
4. **PROP-FRA** :
   - M-1 : quatre limites ajoutées (rotation de feuille PQ sans `-Enn`, `honnete(p)` et choix du pair contrôlé, antécédents atteints seulement par un échange légitime, règles obligatoires).
   - M-2 : la limite de l'évaluateur dit que le premier conjoint de FRA-04-P02 est retiré par `eval_text` et relève de RUST-02.
   - M-3 : l'étage `confirmation` cite « la lecture de la confirmation échoue ou la connexion se ferme » (§11.3), qui couvre la seconde trame de requête. Vérifié dans le code : `aether-key-negotiation/src/server.rs`, branche `_ =>` après la lecture (l. 600-619), rollback puis `rejected`. FRA-01-E06 cite le §11.3 ; son énoncé ne change pas. La liste d'étages de PROP-IDE est recopiée (Y-05).
   - M-4 : X-25 exige, pour chaque couple (propriété, profil), une trace de profil où l'antécédent est atteint. Sept couples ne l'atteignaient pas (FRA-01-P07, FRA-02-P03 sous ADV-GW-ALT, FRA-02-P04 ×3, FRA-02-P05 ×2 : un de plus que les trois fiches du relecteur). Cinq traces prolongées : PT-NET-01, PT-GWALT-01, PT-PEER-06, PT-RELAY-02, PT-FAULT-01.
   - M-5 : voir §3.
5. **X-17 à X-25 obligatoires** : les trois sorties anticipées sont retirées de `check_props.py` ; `conventions` absent donne X-19. Cas `INV-X17-required`, `INV-X18-required`, `INV-X19-required`. PROP-IDE déclare `conventions.never_reached` pour AUT-03-P05 (conclusion `0 = 1`) ; une déclaration dont une trace atteint l'antécédent est refusée.
6. **Réserve 3** : 132 lectures retirées de 39 traces, une seule lecture par tentative partout. La fusion n'est faite que si les faits de l'instantané retiré sont exactement ceux de l'instantané gardé : c'était le cas des 39. Deux lectures sans début de tentative (PT-NET, REG-C4a) en reçoivent un. **Réserve 6** : voir §3.

## 5. Mutants (copies jetables d'un arbre à 0 erreur)

15 mutants, 15 détectés : option X-17 rétablie, X-19 `conventions` facultatif, X-25 sans `fired > 0`, `never_reached` sans contrôle d'atteinte, sans contrôle de nature, exception retirée (AUT-03-P05 en erreur), option X-18 rétablie, FRA-04-P01 ancien énoncé, X-27 sans destinataire, sans `conditions_result`, M6 du relecteur, et quatre mutants de la garde de circularité.

## 6. Corrections recommandées, non faites

Référentiel (`formal/specification/reference/`) :
- `events.yaml` : paramètre `attempt` sur `OrionNegotiationStarted` et `OrionTrustStateRead` (aujourd'hui dans `event_additions`), et sur `NegotiationAttemptFailed`, qui ne porte que le profil et le numéro : c'est ce qui limite AUT-03-P08.
- `events.yaml` : un événement ou un paramètre qui relie une connexion à sa tentative (`att(s)` est une fonction de convention).
- `events.yaml` : valeurs fermées de la raison d'un début de tentative (`connect`, `retry`) ; points de lecture d'Orion (le code ne lit qu'une fois par tentative, `pt_request` et `pt_response` ne servent plus côté Orion).
- `events.yaml`, LIN-01, `state.yaml` : ancien ordre (consommation au rang 12), périmé depuis B61 ; AMB-92.
- `events.yaml` : `target`, `timestamp`, `req` sur `RequestAccepted` et `req` sur `RequestReceived` ; point d'horloge `freshness(s)` par connexion ; trames partielles et seconde trame de requête sans événement.
- `hypotheses.yaml` : H-RELOAD-SER, proposée par PROP-IDE.
- Liste fermée des étages de refus, dont `confirmation` au sens du §11.3.

`mutation-lot.yaml` :
- MUT-02 attend FRA-02-P03 contredite ; retirer la comparaison de la gateway désignée contredit FRA-02-P04.
- La trace 2 de la réfutation de FRA-02-P04 (rotation de feuille PQ) ne doit pas compter pour la sensibilité de MUT-02.

Ailleurs : `prop-schema/schema.yaml` ne connaît ni `proposed_hypotheses` ni `conventions.never_reached` ; après fusion du contrat corrigé, repasser les paraphrases du §8 en citations mot pour mot.

## 7. Réserves

1. `dfed6610` et `76e593dc` ne sont pas à 0 erreur seuls : le validateur change avant les registres, et PROP-IDE ne redevient vert qu'à `034c8fbe`. La tête `84a6f855` est verte.
2. AUT-03-P08 : la trace « reconnexion entre l'expiration et l'échec » suppose que la nouvelle tâche tourne pendant que l'ancienne finit son dernier pas. Je n'ai pas vérifié le type de runtime tokio. La trace « la tentative interrompue n'enregistre rien » est admise par le modèle d'événements, mais je n'ai trouvé aucun `await` entre l'expiration et le journal d'échec dans le code : elle n'est sans doute pas atteignable aujourd'hui. Le nouvel énoncé est vrai dans tous les cas ; l'ancien ne l'était que sans concurrence.
3. AUT-03-P08 est plus faible : il ne dit rien d'une tentative lancée par une autre boucle, et l'échec d'une autre boucle au même numéro le satisfait. Inscrit dans les limites.
4. M-4 : les traces prolongées atteignent l'antécédent par un échange légitime ajouté après le refus. Elles montrent la non-vacuité, pas la résistance à l'attaque (inscrit dans les limites de PROP-FRA).
5. m-R4-2 : `authentication.rs` n'a pas été relu dans cette vague ; l'empreinte du contrat en tête des `.md` reste celle de la branche, antérieure à D-60.
6. Les réserves 3 et 6 partagent le commit `8e73c8b1` (même fichier). Le diff de `prop-fra.yaml` contient des ancres YAML renumérotées, sans effet sur le contenu.
7. Y-09 de `check_ide.py` fait maintenant double emploi avec X-25, et `NEVER_FIRES` avec `conventions.never_reached`. Non retirés.
8. Artefact relevé, non corrigé : dans AUT-03-E02, la tentative de `t3` commence par `OrionNegotiationStarted(pr1,connect,2;…)`, raison `connect` avec le numéro 2.
