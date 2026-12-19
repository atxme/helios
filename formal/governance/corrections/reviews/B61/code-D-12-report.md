# D-12 (B61) : re-read the client trust at commit

Statut : DONE_WITH_CONCERNS

## Fiche
D-12, `fixes.yaml` (rationale du 2026-12-18) et `reviews/B61-classement.md` (section D-12, classement validé).
Contrat : commits 2d65138f et 71dccb0d, NEGOCIATION-DE-CLE-V5.md §11.2 étape 4.

## Commit
- 95f92d19 `fix(heliosd): re-read the client trust at commit (D-12)` (test et correctif dans le même commit)
- Fichiers : aether/src/key_negotiation/messages.rs ; heliosd/src/key_negotiation/{mod.rs, protocol.rs, transaction.rs, tests/admission_generation.rs, tests/fixtures.rs, tests/transaction.rs}

## Test ajouté
- `a_client_certificate_that_expires_while_preparing_does_not_commit` (heliosd, tests/transaction.rs) : prepare avec un certificat client valide 1 s, handshake observé, attente 3 s (expiration par l'horloge du code), confirm doit être refusé ; la transaction reste en `Preparing` jusqu'au rollback du garde (generation réservée), puis le PSK précédent est restauré et le slot est `Empty`.
- `a_client_still_valid_at_the_commit_commits` : même parcours avec un certificat valide, le slot devient `Committed`.
- Fixture : `pq_fixture_expiring_after(not_after)` (tests/fixtures.rs).

## Échec avant correctif
```
test key_negotiation::tests::transaction::a_client_certificate_that_expires_while_preparing_does_not_commit ... FAILED
thread '...' panicked at crates/heliosd/src/key_negotiation/tests/transaction.rs:1657:5:
an expired client certificate must not commit
test result: FAILED. 0 passed; 1 failed; ... finished in 3.14s
```

## Après correctif
- `scripts/wsl-cargo test -p heliosd` : 535 passed, 0 failed (lib), plus les tests d'intégration.
- `scripts/wsl-cargo test -p aether` : 394 passed + 5 passed, 0 failed.
- `fmt --all -- --check` : OK (après `fmt --all` appliqué à mod.rs).
- `clippy --workspace --all-targets -- -D warnings` : OK (seuls les avertissements de manifeste Cargo.toml préexistants).
- `clippy --workspace --all-targets --all-features -- -D warnings` : OK (web/dist copié temporairement depuis ~/helios/web/dist, supprimé ; non commité).

## Ce que fait le correctif
- aether : la règle de confiance du certificat client (empreinte acceptée + chaîne vers un émetteur admis, à l'instant donné) est extraite de `AuthenticatedKeyNegotiationRequest::verify_against` dans `verify_client_certificate_trust` (pub, nouvelle fonction ; `verify_against` l'appelle, comportement inchangé). Pas de duplication de la règle.
- heliosd : `Transaction` garde `client_certificate` et `certificate_sha256` (rien de plus).
- `confirm` : étape 4 placée après l'attente de la preuve de handshake et après le bloc de comparaison-échange (qui fait `settle_admission`), juste avant `raise_security_floor`. Relecture par `client_trust_holds` (identité admise pour l'empreinte TLS, puis `verify_client_certificate_trust` avec les émetteurs courants). Échec : log warn, `Err(Rejected)`, le garde de `server.rs` appelle rollback avec la génération réservée (D-08). Pas de changement de plancher, pas de persistance.
- Interfaces D-08, D-16, D-17 intactes.

## Non fait / préoccupations
- La révocation n'est pas testée directement : les tests n'ont pas de registre (`registry: None`), la révocation passe par `registered_identity` / `client_leaf_issuers` côté registre. Seule l'expiration est couverte, comme le prévoit la mission.
- Le test prend environ 3 s de temps réel (attente de l'horloge murale).
- `client_trust_holds` reprend la recherche d'identité de `prepare` sous une forme réduite (sans les journaux de refus de `prepare`) : une légère duplication de la recherche par empreinte, à factoriser si on veut une seule source.
- Trailer de commit : `Co-Authored-By: Claude <noreply@anthropic.com>` (règle du dépôt demandée par le brief), et non la ligne Haiku de la consigne d'attribution.

## Ronde de correction 1

Base : 19c7dca0 (D-56 sur 95f92d19). Commit de la ronde : voir `git log` (test(heliosd): … (D-12)).

- Important 1 (relecture de l'épingle/identité sans registre) : test ajouté `a_client_whose_pinned_identity_changes_while_preparing_does_not_commit`. Après prepare et handshake, l'épingle PQ du pair est remplacée dans le réseau partagé, le pair reste admis ; confirm refusé (Rejected), la transaction reste `Preparing`, rollback avec la génération réservée restaure le PSK précédent et le slot devient `Empty`.
- Contrôle de mutation : re-lecture désactivée dans protocol.rs (`if false && !self.client_trust_holds(...)`) : les deux tests `a_client_whose_pinned_identity_changes…` et `a_client_certificate_that_expires…` échouent (panics l. 1731 et l. 1659 du test). protocol.rs restauré depuis une copie avant commit.
- Mineur 1 : test d'expiration à `test_now() + 2`, attente de 4 s.
- Mineur 2 : test d'expiration donne un plancher StaticPsk inférieur au mode demandé (MlKem) ; assertion que `minimum_key_negotiation_mode` reste `Some(StaticPsk)` après refus.
- Non faits, décision du coordinateur : M3 (recherche d'identité dupliquée), M4 (double prise du verrou), test de révocation (écart connu).

Vérifications : `scripts/wsl-cargo test -p heliosd` : 536 passed, 0 failed (lib) ; `-p aether-key-negotiation` : 39 passed, 0 failed ; fmt --check OK ; clippy --workspace --all-targets -D warnings OK ; avec --all-features OK (web/dist copié puis supprimé).
