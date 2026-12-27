# B62 : relecture du classement de D-198 à D-204, et de la carte OBS-03-P06

Date : 2026-12-27. Relecteur de classement, distinct du coordinateur et de la session hôte.
Révision relue : `2560c2fb` (diff `22e80bca..2560c2fb`) dans `~/helios-worktrees/formal`,
branche `docs/verification-formelle-v5`. Code lu à `0d737402` (`main`, Helios 6.11.29 / Orion 7.11.23),
et à `4e66feec` ou `46f21d6f` pour l'état d'avant. Critères : `METHODE.md`, `DEC-22` (1), `DEC-25`.

Exécuté : `check_corrections.py` (0 erreur, `--impacts` vide pour D-198 à D-201), `check_obs.py`
(0 erreur), `git show`, `git log`, `git diff`, `grep`. Rien compilé. Pour les tests, je cite le journal
de la régression complète de ce matin sur `main` (`~/.claude/jobs/b690a017/tmp/lot/full.txt`) : les
sept tests cités y sont `ok`. La révision exacte de ce journal n'y figure pas : je ne l'ai pas vérifiée.
« Échouerait sans la correction » : vérifié par lecture seulement.

| Fiche | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| D-198 | à corriger : les six points sont tenus, mais les commits et la version sont faux | `code+contrat` (la fiche dit `code`) | moyenne | non |
| D-199 | à corriger : le cas (2) reste ouvert en partie, un commit manque, « §5.3 précisé » est faux | `code` | moyenne | non |
| D-200 | confirmé ; une réserve | `code+contrat` (la fiche dit `code`) | faible | non |
| D-201 | confirmé ; des réserves | `code` | faible | non |
| D-202 | constat réel ; à compléter (DEC-25) | `contrat`, ou `code` si l'option plus sûre est retenue | faible | à motiver (voir plus bas) |
| D-203 | confirmé | `contrat` | faible | non |
| D-204 | confirmé | `code` | faible | non |
| OBS-03-P06 | confirmée ; une réserve sur F-02 | — | — | non |

## D-198 (`fixes.yaml:6243`, `CORRECTIONS.md:146`)

Source : `B62-vague-44.md`, points (1) à (6), relevés par lecture de `46f21d6f`.

- (1) Confirmation. Tenu. Sans `publication_confirmed`, Orion refuse avant tout appel
  (`apps/orion/src-tauri/src/operator/ceremony/gateway.rs:137`, `:451-462`). Test
  `a_replacement_whose_publication_is_not_confirmed_opens_nothing` (`…/gateway/tests.rs:464`) : il
  vérifie `remote.calls().is_empty()` et échouerait sans la garde. Seul Orion appelle la révocation
  avec remplaçant : `git grep with_replacement` ne trouve aucun autre appelant.
- (2) « Redémarrer » avant la publication. Tenu. Orion : `apps/orion/src/views/astra/gatewayRows.ts:57-58`,
  `:147-160` (`PUBLISH_BEFORE_RESTART_SENTENCE`). Console : `web/src/components/CertificateDomainPanel.tsx:484-492`.
  Les tests TypeScript qui le prouvent ne sont pas cités dans la fiche : `an_unpublished_replacement_asks_for_no_restart`,
  `a_revoked_leaf_gives_the_delay_then_its_end` (`gatewayRows.test.ts:249`, `:276`), et le test de la
  console ajouté par `fdba3efb` (`CertificateDomainPanel.test.tsx`).
- (3) Délai de 24 heures. Tenu, dans les limites de `DEC-26` (réponse 32) : signalé, rien n'est coupé
  d'office (`crates/heliosd/src/key_negotiation/identity.rs:328-340`, `RESTART_DELAY_HOURS`, `. OVERDUE`).
- (4) Ordre au journal. Tenu (`crates/heliosd/src/certificates/service.rs:404-418`). Test
  `a_revoked_identity_is_said_with_its_order_and_its_delay` (`…/key_negotiation/tests/wiring.rs:234`) :
  les chaînes `do not restart before`, `within 24 hours`, `First publish the replacement` et `OVERDUE`
  n'existaient pas avant `fdba3efb`, donc il échouerait.
- (5) 403 d'un opérateur non admis. Tenu à `0d737402`, mais **par `f5599520`**, qui a remplacé la
  première version de `fdba3efb` : seul un 403 est définitif, et seulement si la vue de la gateway reste lisible
  (`crates/astra-operator/src/operations/gateway_identity.rs:1783-1798`). Le test
  `a_publication_refused_for_good_can_be_discarded_and_a_passing_one_cannot`
  (`…/gateway_revocation/tests.rs:705`) échouerait sans la correction : les lignes (403, non admin),
  401, 404, 409 et 502 donnaient un refus définitif.
- (6) `network.toml` amputé. Le comportement est voulu et écrit (NEGOCIATION §11.1, texte ajouté par
  `fdba3efb`, à `0d737402` vers la ligne 1789). C'est l'option qui ferme (le pair manquant est
  refusé) et elle suit `DEC-26` (27 b, c). Aucune garantie n'est affaiblie.
- **Commits faux.** `007c519f` ne corrige aucun point : il est antérieur à `46f21d6f`, la révision
  que vague-44 a lue (`git merge-base --is-ancestor 007c519f 46f21d6f` réussit). C'est même lui qui a rendu
  jetable un enregistrement refusé en 403, ce dont part le point (5). La correction d'ECA-63 est la suite
  linéaire `fdba3efb`, `247c694f` (textes, journal, refus définitif), `f5599520` (point 5 dans sa forme
  finale, ROTATION §10.2) et `a47b4d90` (fixtures).
- **Version fausse.** Ces quatre commits entrent tous dans `42da2c29`, Helios 6.11.23 / Orion 7.11.17.
  6.11.25 / 7.11.19 (`d37e7036`) n'apporte rien à D-198. `merged_in: 2a39c7c0` est juste : c'est la
  fusion de `0d737402` dans la branche dédiée, et `0d737402` contient tout.
- **Disposition.** ROTATION §10.2 et NEGOCIATION §11.1 changent avec le code. Selon `METHODE.md`
  (précédents D-187 et D-193), c'est `code+contrat`.
- Branche `fix/gateway-revocation-notices` : attestée par `8121451e`.
- `reexamen` : il faudrait citer ECA-67 (`ce581f0c`, `16f01c50`, `cf247051`, `045edb8d`, Helios
  6.11.28). Entre 6.11.23 et 6.11.27, la gateway refusait toute révocation de sa propre identité. Les
  tests de D-198 utilisent des doublures et ne le voyaient pas. Cela ne rouvre aucun des six points,
  mais le parcours n'a fonctionné de bout en bout qu'à partir de 6.11.28.
- Hors proposition : vague-44 notait aussi que la coupure ne passe que par la console et que son texte
  omet le réenrôlement. À `0d737402`, le texte le dit (`CertificateDomainPanel.tsx:420`).

## D-199 (`fixes.yaml:6282`) : F-01, huit cas

- Constat réel à `4e66feec` (ancres de F-01 relues).
- À `0d737402` : les cas (1), (3) (à la confirmation et à la relecture de confiance), (5), (6), (7)
  et (8) sont nommés par `7b637123` (`protocol.rs:554`, `:588`, `:637`, `:724`, `:784`, `:796`, `:818` ;
  `transaction.rs:1780`).
- Le cas (4) est nommé (`protocol.rs:266`, `:279`), mais par **`8c3c57ad`** (ECA-58), qui n'est pas cité.
- **Le cas (2) reste ouvert en partie.** `8c3c57ad` ajoute une seule ligne,
  « no usable confirmation in time » (`crates/aether-key-negotiation/src/server.rs:654-660`), pour trois
  causes : délai dépassé, trame illisible, confirmation étrangère (mauvais identifiant ou challenge). F-01
  vise précisément l'absence de distinction (« qu'aucune ligne ne distingue »). §5.3 demande « le motif
  réel […] nommé ». « in time » est même faux pour une confirmation étrangère arrivée à temps. Aucun test
  ne couvre cette ligne.
- Tests : `each_refused_confirmation_names_its_cause` (`journal.rs:154`) et
  `a_floor_raised_for_a_removed_peer_is_refused_and_named` (`:199`) échoueraient sans les lignes
  ajoutées. Les cas (2), (6) « génération changée », (7) et le refus au plafond (`server.rs:304`)
  n'ont pas de test.
- « V5 §5.3 précisé » est faux. `7b637123` ne change que §4.5 (un seul bloc de diff, ligne 849), et
  `git diff 4e66feec 0d737402` ne touche pas §5.3 (lignes 916 à 980). ECARTS cite §5.3 comme clause
  concernée, sans la modifier.
- Branche `fix/gateway-negotiation-refusals` : introuvable dans le dépôt. `7b637123` est sur la lignée
  de `main` (`7b637123`, puis `087fd709`, puis `46f21d6f`), sans fusion.
- Conclusion : la fiche ne doit pas être `fusionne` en l'état. Soit elle reste à `classe` pour le cas (2),
  soit le reste passe sur une nouvelle fiche `a_classer`. Dans les deux cas, ajouter `8c3c57ad`.
  La correction la plus sûre est d'écrire une ligne distincte pour chacune des trois causes, sans rien
  changer sur le fil.

## D-200 (`fixes.yaml:6307`) : F-02

- Constat réel à `4e66feec` : `limiter.admit(fingerprint.clone(), …)`. Corrigé à `0d737402`
  (`server.rs:397`, `admitted_peer`).
- Test `the_two_certificates_of_a_renewal_share_one_budget` (`crates/aether-key-negotiation/src/tests/session_rules.rs:327`) :
  huit négociations avec `client`, puis une neuvième avec `client_successor`, qui doit être refusée avec
  `rate`. Avec un compteur par empreinte, la neuvième passe : le test échouerait.
- §4.5 est récrit dans le sens strict (« le pair que désigne l'empreinte admise […] et du certificat
  présenté »). L'ancien texte (« l'empreinte admise et donc sur le pair ») était ambigu pendant un
  recouvrement. Le code et le contrat changent tous les deux : la disposition est `code+contrat`, pas `code`.
- Version Helios 6.11.20 / Orion 7.11.15 (`46f21d6f`) : juste. `merged_in` : juste.

## D-201 (`fixes.yaml:6331`) : F-03

- Constat réel à `4e66feec` : `Internal` aux deux contrôles du dernier verrou. Corrigé : `Rejected`
  et une ligne au journal (`protocol.rs:778-799`).
- Test `a_peer_removed_at_the_signature_is_refused_and_named` (`journal.rs:232`) : il vérifie `Rejected`
  et échouerait avec `Internal`. Il ne couvre que la transaction absente, pas la génération changée.
- La disposition `code` est juste : §11.2 dit déjà `rejected` pour un pair retiré (ligne 2122 environ).
  Mais « V5 §11.2 précisé » est faux : le seul bloc de §11.2 qui change depuis `4e66feec` (vers la
  ligne 2220) porte sur le veilleur et ne vient pas de `7b637123`.
- `clauses` : F-03 cite §5.3 (`| rejected | … |`), à ajouter à côté de §11.2.
- `reexamen` : nommer les entrées, OBS-01-P01 (`prop-obs.yaml:86`) et CT-OBS-01.
- Même remarque sur la branche que pour D-199.

## D-202 (`fixes.yaml:6355`) : F-04

- Constat réel, toujours présent à `0d737402` : `500` n'est atteint que sur un retrait effectif. C'est la
  contradiction CT-37 d'AUD-04, encore `incertaine`.
- Gravité faible, juste : la réponse ne va qu'à l'appelant authentifié (VIP, clé WireGuard, ML-DSA), et
  elle ne porte que sur son propre slot.
- **DEC-25** : la fiche n'examine pas l'option code, qui tient le « jamais ». Elle consiste à répondre
  `204` aussi en cas d'échec d'écriture, la panne restant au journal. Orion ne fonde aucune décision sur
  cette réponse (§7.5), donc cette option ne coûte rien. L'option contrat, au contraire, restreint une
  phrase normative et la propriété OBS-02 (« réponse uniforme »).
- À corriger : soit retenir `code`, soit garder `contrat` en motivant dans la fiche pourquoi l'option
  code n'est pas plus sûre et pourquoi `weakens_guarantee: false` tient. Le seul argument possible est
  que l'information ne va qu'au propriétaire authentifié de son propre slot. Si cet argument ne suffit
  pas, c'est `escalade`.

## D-203 (`fixes.yaml:6371`) : F-05

- Constat réel, inchangé à `0d737402` (`crates/helios-api/src/key_negotiation.rs:223-233`, commentaire
  « Idempotent like every other no-op »). Sans service, aucun slot n'existe : un `204` ne révèle rien
  et ne change rien. Les deux options se valent pour la sécurité. `contrat` est acceptable, gravité
  faible, `weakens_guarantee: false`.

## D-204 (`fixes.yaml:6387`) : F-06

- Constat réel, présent à `0d737402` : `server.rs:587` et `:686` attendent `prepare` et `confirm` sans
  observer `connection.closed()`, et `protocol.rs:649` dort dans l'attente du handshake.
- `code` est juste : §4.5 et §11.3 sont clairs (« la connexion se ferme » est une cause de rollback).
  Gravité faible, justifiée. « Sans relâcher l'échéance » est l'option sûre. Ajouter §11.3 aux `clauses`.

## OBS-03-P06 (`prop-obs.yaml:2572`) et constats F-01 à F-06

- La citation de la clause et celle de F-02 sont mot pour mot dans NEGOCIATION à `0d737402`, lignes
  852-853, à cheval sur un retour à la ligne.
- Ancres à `0d737402` : `lib.rs:116` (`pub const MAX_NEGOTIATIONS_PER_IDENTITY: u32 = 8;`) et
  `server.rs:397` (`limiter.admit(admitted_peer.clone(), Instant::now())`) sont exactes, et identiques à
  `2a39c7c0`. Le test cité existe et passe.
- La correspondance est juste : `resolve_admitted_peer` lie l'empreinte au pair avant le budget
  (`server.rs:378-391`). L'énoncé, la portée et la mutation ne bougent pas. CT-OBS-21 devient la
  contre-trace de la mutation. Rien ne s'affaiblit.
- Réserve sur F-02 : `check_obs.py` (O-07) exige que la citation figure dans le texte actuel, donc
  `quote` porte le texte d'après la correction alors que `revision` reste `4e66feec`. Il faudrait noter
  dans `follow_up` le texte d'origine (« porte sur l'empreinte admise et donc sur le pair, indépendamment
  des adresses qu'il utilise »).
- `follow_up` de F-01 : « corrigé » est trop fort, voir D-199 cas (2).

## Corrections demandées

1. D-198 : `commits` = `fdba3efb`, `247c694f`, `f5599520`, `a47b4d90` (retirer `007c519f`). `version` =
   Helios 6.11.23 / Orion 7.11.17. `disposition: code+contrat`. Citer les tests TypeScript du point (2)
   et ECA-67 dans `reexamen`. Même chose dans `CORRECTIONS.md:146`.
2. D-199 : ne pas la passer `fusionne` tant que le cas (2) n'est pas réglé (une ligne par cause), ou
   ouvrir une fiche pour ce reste. Ajouter `8c3c57ad`. Retirer « §5.3 précisé ».
3. D-200 : `disposition: code+contrat`.
4. D-201 : retirer « §11.2 précisé », ajouter §5.3 aux `clauses`, nommer OBS-01-P01 et CT-OBS-01.
5. D-199 à D-201 : la branche `fix/gateway-negotiation-refusals` n'est pas attestée. L'écrire comme non
   vérifiable, ou mettre « commit direct sur `main` ». `CORRECTIONS.md:147` : seul §4.5 est précisé.
6. D-202 : traiter l'option code (DEC-25) et motiver `weakens_guarantee`.
7. D-204 : ajouter §11.3. F-02 : garder le texte d'origine dans `follow_up`. F-01 : nuancer « corrigé ».

## Non vérifié

Rien n'a été compilé ni exécuté hors des validateurs. Je n'ai pas vérifié :

- la révision du journal de régression ;
- les tests TypeScript, au-delà de leur présence et des totaux vitest du journal ;
- le comportement réel d'Orion et de la console (textes lus seulement) ;
- l'échec des tests sans la correction, que j'ai seulement déduit à la lecture ;
- l'existence de la branche `fix/gateway-negotiation-refusals` hors de ce dépôt ;
- la réécriture des fichiers que ce lot ne touche pas (`PROP-OBS.md`, `B17.md`, `tracking.yaml`) ;
- les autres cartes de PROP-OBS à la nouvelle révision.

Hors mandat : cryptanalyse et composition cryptographique.
