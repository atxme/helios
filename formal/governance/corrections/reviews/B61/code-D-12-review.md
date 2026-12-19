# Revue D-12 (B61) : relire la confiance du client au commit

Commit 95f92d19 (base ae1ad8ff). Revue sans cargo, lecture seule.

## Verdicts
- Conformité au contrat (NEGOCIATION-DE-CLE-V5.md §11.2 étape 4, §3.4) : ✅
- Qualité : correcte, avec réserves (0 Critique, 1 Important, 4 Mineur)

## Vérifications demandées

1. Placement et rollback : ✅. La relecture (protocol.rs, bloc « §11.2, step 4 ») vient après la boucle d'attente de preuve de handshake, après le compare-and-swap de génération (settle_admission) et avant `raise_security_floor`, donc avant tout plancher, persistance, promotion de PSK ou journal durable. `confirm` n'a qu'un chemin de commit. Un échec renvoie `Rejected` sans effet de bord ; le garde de la connexion (aether-key-negotiation/src/transaction.rs, appel à `rollback`) restaure sous la génération réservée (D-08). Le test vérifie l'état `Preparing` avant rollback, puis le PSK précédent restauré et le slot `Empty`.

2. Règle partagée : ✅. `verify_client_certificate_trust` est un déplacement à l'identique du corps de `verify_against` : même ordre (empreinte, puis émetteurs avec conservation de la dernière erreur, puis signature de requête), mêmes erreurs (`PqCertificateFingerprintMismatch`, `InvalidPqCertificate` ou l'erreur du dernier émetteur). `validate` et `assert_fresh` restent dans `verify_against`, avant l'appel, dans le même ordre. La clé WireGuard passée au commit est celle de la transaction, égale à celle de la requête puisque `prepare` refuse toute divergence. La validité à l'instant est évaluée par `certificate.verify(..., now)`. Rien de ce que la requête vérifie sur le certificat n'est omis. Seule la signature de requête n'est pas rejouée, ce qui est voulu : l'étape 2 vérifie la signature de la confirmation, avec la clé gardée dans la Transaction. La fonction est `pub` et ré-exportée ; elle est utilisée aussi par heliosd. Pas d'autre appelant de `verify_against` affecté.

3. `client_trust_holds` vs recherche de `prepare` : aucun contrôle perdu. Détail :
   - Registre : `registered_identity` à l'instant courant, puis `identity.wg_public_key == peer_key` (équivalent de la comparaison de `prepare` avec la clé de la requête). L'empreinte PQ vient de l'identité du registre, comme à la requête.
   - Sans registre : pair retrouvé par empreinte TLS et clé, empreinte PQ prise sur l'épingle ; absente donc refus. Équivalent à `prepare`.
   - Émetteurs : `client_leaf_issuers(now)` relus, donc les ancres et émetteurs en vigueur à l'instant (pas de rechargement à chaud des ancres TLS, conforme à la mission).
   - Ce qui n'est pas rejoué : la présence du pair dans `network.peers` pour la branche registre (couverte par `settle_admission`, explicitement exclu par le contrat) et le plancher de mode (non listé à l'étape 4). Les messages de refus détaillés de `prepare` sont absents (voir Mineur 3).
   La duplication est donc de la recherche, pas de la règle.

4. Hygiène : ✅. `Transaction` garde un `PqCertificate` public et l'empreinte SHA-256 TLS, aucune clé privée ni secret. Le `client_pq_public_key` existait déjà. Aucun nouveau journal d'identité hors du format existant (hex_prefix de la transaction, `peer = %public_key`). Le message de refus ne contient ni empreinte ni certificat. Pas de zeroize nécessaire.

5. Tests :
   - Expiration : épingle bien le défaut (échec avant correctif constaté, 3,14 s ; le commit était signé). Elle vérifie le refus, l'absence d'effet durable avant rollback (slot toujours `Preparing`) et la restauration. Elle ne vérifie pas explicitement que le plancher n'a pas été relevé : voir Mineur 2.
   - Test de non-régression « toujours valide » : bon.
   - Révocation : le harnais passe `registry: None` (fixtures.rs:531, interop.rs:309) ; construire un `CertificateRegistry` signé avec état de révocation est lourd, je ne le recommande pas dans ce commit. En revanche un test minimal sans registre est faisable : muter `network.peers[0].key_negotiation_pq_certificate_sha256` (épingle remplacée par une autre empreinte) ou `key_negotiation_certificate_sha256` entre `handshake_happens` et `confirm`, sans retirer le pair (sinon `settle_admission` refuse avant). Il couvrirait la branche « pin ou identité relue » de `client_trust_holds`, qu'aucun test n'exerce aujourd'hui. Voir Important 1.
   - Test à 3 s d'horloge murale : acceptable. `unix_time_now` lit `SystemTime`, que `start_paused` n'affecte pas, et il n'existe aucune abstraction d'horloge à injecter ; en créer une dépasserait le périmètre. Trois secondes sont tolérables, mais voir Mineur 1 sur la marge.

6. Périmètre : ✅. Aucun changement sans rapport (le fmt de mod.rs porte sur l'import ajouté), code en anglais, pas de TODO. Les ajouts de champs dans deux constructeurs de tests existants sont nécessaires.

## Constats

### Critique
Aucun.

### Important
1. Couverture manquante de la branche « épingle/identité relue » (protocol.rs, `client_trust_holds`, environ lignes 940-975). Seule l'expiration est testée ; la lecture des épingles, qui est la moitié du contrat de l'étape 4 (« épingles et ancres en vigueur »), n'a aucun test. Un refactor pourrait la supprimer sans casser la suite. Correctif : ajouter un test (tests/transaction.rs) qui, après `prepare` et `handshake_happens`, remplace l'épingle PQ du pair dans le réseau partagé puis attend un `confirm` refusé et un rollback propre. Pas de sleep nécessaire.

### Mineur
1. tests/transaction.rs : `pq_fixture_expiring_after(test_now() + 1)` ne laisse que 0 à 1 s de marge à `prepare` (ML-DSA-87 plus quelques verrous) avant l'expiration ; sur machine chargée, `prepare` peut échouer pour la mauvaise raison (« expect: the certificate is valid when the request is made »). Utiliser `+ 2` avec une attente de 4 s, ou garder +1 et accepter le risque de flaky ; préférer +2.
2. Le test d'expiration n'affirme pas que le plancher de sécurité et la persistance n'ont pas bougé (mode MlKem déjà plancher dans `gateway_with`, donc peu discriminant). Ajouter une assertion sur `network.peers[0].minimum_key_negotiation_mode` inchangé ou, mieux, un test avec plancher inférieur au mode demandé, où le relèvement serait visible.
3. protocol.rs, `client_trust_holds` : la recherche d'identité est dupliquée par rapport à `prepare` (lignes 80-135 de protocol.rs), et le refus ne distingue pas ses causes (le journal liste les causes possibles en une phrase). Factoriser une fonction de résolution `(clé admise, empreinte PQ)` partagée par `prepare` et `client_trust_holds` éviterait une divergence future ; sinon laisser ainsi et le noter. Le rapport le signale déjà.
4. protocol.rs, bloc de relecture : deuxième prise du verrou des transactions juste après le compare-and-swap. Les champs `client_certificate` et `certificate_sha256` pourraient être clonés dans le bloc du compare-and-swap (l'entrée `active` y est déjà lue plus haut, dans le premier bloc de `confirm`). Cela supprime un `await` et le cas `active.get` qui échoue entre-temps. Sans conséquence de correction (refus propre dans ce cas).

## Remarque hors périmètre
Le trailer de commit utilise `Co-Authored-By: Claude <noreply@anthropic.com>` alors que la consigne d'attribution de la session demande la ligne `Claude Sonnet 5.5` ; le rapport en rend compte (règle du brief). À aligner au besoin avant fusion.
