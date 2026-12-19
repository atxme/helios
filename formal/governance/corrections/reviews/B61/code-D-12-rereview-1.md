# D-12, relecture de la ronde de correction 1

Base 19c7dca0, tête 7706a897 (un seul fichier, tests/transaction.rs, tests uniquement). Relecture statique : pas de cargo, donc le contrôle de mutation et les 536 tests rapportés ne sont pas rejoués ici.

## Verdicts

### Important (relecture épingle/identité) : ADDRESSED
Test `a_client_whose_pinned_identity_changes_while_preparing_does_not_commit`.
- Séquence : prepare (épingle conforme), `handshake_happens`, remplacement de `key_negotiation_pq_certificate_sha256` par `"00"*32` dans le réseau partagé, pair toujours présent et admis, puis confirm.
- Dans `confirm`, la seule lecture de cette épingle est celle de `client_trust_holds` (protocol.rs, branche de repli sans registre : le fixture a `registry: None`). La lecture de protocol.rs:872 appartient au chemin release, pas à confirm. L'identité TLS (`key_negotiation_certificate_sha256`) n'est pas modifiée, donc les contrôles d'admission en amont passent et seule la relecture au commit peut refuser. Le test ne passe donc que si cette relecture existe, ce qui concorde avec la mutation rapportée (`if false && ...`, panic l. 1731).
- Assertions : refus `Rejected`, rollback avec la génération réservée, dernier PSK écrit égal au précédent, slot `Empty`. Complet.
- Non vérifié ici : l'exécution de la mutation elle-même (rapport de l'implémenteur).

### M1 (marge d'expiration) : ADDRESSED
Validité `test_now() + 2`, attente 4 s : le certificat reste valide pendant jusqu'à 2 s de prepare lent, et est expiré avec 2 s de marge à l'attente. Le test ne devient flaky que si prepare dépasse environ 2 s, ce qui est largement plus robuste que 1 s. Coût : +1 s de durée de test, négligeable.

### M2 (plancher inchangé après refus) : ADDRESSED
Vérifié que l'appariement est discriminant :
- Plancher initial `StaticPsk`, requête de `request()` en `MlKem` (fixtures.rs:130).
- `raise_security_floor` (transaction.rs:470-487) relève quand `mode != current && mode.satisfies(current)`. MlKem satisfait StaticPsk et diffère : un commit aurait donc fait passer le plancher à `Some(MlKem)`.
- L'assertion `peers[0].minimum_key_negotiation_mode == Some(StaticPsk)` après refus et rollback échouerait si le plancher avait été relevé (et le rollback le restaure d'ailleurs, transaction.rs:1301, donc l'assertion couvre aussi l'état final cohérent). Le changement de `gateway_with(.., MlKem)` vers `StaticPsk` ne modifie pas le reste du test : le PSK précédent est injecté indépendamment du plancher.
- Réserve mineure : l'assertion est prise après `rollback`, qui restaure le plancher. Elle prouve l'état final, pas que le plancher n'a jamais été relevé entre confirm et rollback. Comme `raise_security_floor` vient après la relecture dans confirm (protocol.rs:~700) et que le refus survient avant, l'ordre est garanti par le code, pas par le test. Acceptable, non bloquant.

### M3, M4, test de révocation : différés, non rouverts.

## Nouveaux problèmes dans le diff de correction
- Critique : 0
- Important : 0
- Mineur : 1 (l'assertion de plancher est postérieure au rollback, voir M2 ; informatif, aucune action requise)
