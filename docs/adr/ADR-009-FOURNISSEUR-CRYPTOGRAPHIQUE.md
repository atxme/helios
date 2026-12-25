# ADR 009 — AWS-LC, seul fournisseur cryptographique

**Statut** : accepté (2026-12-25), à titre temporaire. Un passage à wolfSSL sera
étudié quand sa bibliothèque Rust sera plus mûre.
**Remplace** : le choix de `fips204` et de `curve25519-dalek` dans
[ADR-002](ADR-002-SIGNATURES-PQ.md). Le reste d'ADR-002 est inchangé.

## Context

Aucune règle ne disait quelle bibliothèque fait la cryptographie. Le projet en
utilisait cinq : AWS-LC, `ring` (QUIC et TLS du port public), `fips204` (ML-DSA),
les bibliothèques `dalek` (X25519, contrôle strict d'Ed25519) et `sha2` (TPM).
AWS-LC était présent en deux versions dans un même binaire. Deux effets relevés :

- les secrets de session TLS du port public venaient du générateur de `ring`,
  hors de la règle V5 §4.3 (ECA-17) ;
- les tirages secrets et publics venaient de deux copies d'AWS-LC, et la bannière
  de démarrage nommait la mauvaise version (ECA-18).

ADR-002 avait écarté ML-DSA d'AWS-LC pour deux raisons. La première, une API
instable, est en grande partie levée : ML-DSA est stable dans `aws-lc-rs`, sauf la
signature avec contexte. La seconde, l'incompatibilité avec le mode FIPS, est
discutée dans les conséquences.

## Decision

1. **AWS-LC est le seul fournisseur cryptographique du projet, en une seule
   version**, par `aws-lc-rs` 1.20.0 et `aws-lc-sys` 0.48.0 (AWS-LC 5.16.0). Les
   deux montent ensemble.
2. **Tout y passe** : TLS et QUIC, X25519, Ed25519, ML-DSA-65 et ML-DSA-87,
   ML-KEM, AES-GCM, HKDF, HMAC, SHA-256, l'aléa et les clés X.509.
3. **La signature ML-DSA avec contexte** (V5 §8) utilise l'option `unstable`
   d'`aws-lc-rs`. L'autre voie était d'appeler la bibliothèque C avec du code
   `unsafe` à nous. Une API qui change casse la compilation ; une erreur dans du
   code `unsafe` ne se voit pas.
4. **Le contrôle strict d'Ed25519 reste** : AWS-LC accepte une fausse signature
   dont la clé et `R` sont le point identité. `aether::sig` refuse, avant lui, les
   14 écritures des points de petit ordre.
5. **`cargo deny` applique la règle** en CI : `deny.toml` refuse deux versions
   d'AWS-LC et toute autre bibliothèque cryptographique qu'il nomme, hors
   exceptions. Ajouter une exception, c'est amender cet ADR.
6. **Le nouveau code cryptographique va dans `aether`.** X25519 a sa porte
   unique, `aether::x25519`. Dix autres paquets appellent encore AWS-LC directement ;
   les regrouper facilitera un changement de fournisseur, et n'est pas fait ici.

### Exceptions

| Bibliothèque | Tirée par | Pourquoi |
| --- | --- | --- |
| `ring`, `chacha20poly1305`, `blake2`, `hmac`, `x25519-dalek`, `curve25519-dalek` | `defguard_wireguard_rs` et son BoringTun | WireGuard en espace utilisateur. Nous ne l'appelons pas : le noyau (Linux) et le pilote (Windows) chiffrent. AWS-LC n'a pas BLAKE2s, que WireGuard impose |
| `ring` | `quinn-proto`, pour WebAssembly seulement | jamais construit sur Linux ni Windows |
| `blake3` | `helios-provisioning` | dérive l'adresse des clients : en changer renuméroterait tout le monde. Aucun secret n'en dépend |
| `aes`, `cbc` | `ctap-hid-fido2` | protocole du code PIN des clés FIDO2, sous Linux |
| `sha1` | `axum`, `tungstenite` | poignée de main WebSocket, imposée par la RFC 6455 ; aucun secret |
| `sha2` | `rust-embed`, `tauri-codegen`, `wry` | empreintes de fichiers à la compilation ; `wry` hors Linux et Windows |

Le TPM, le fournisseur de clés de Windows et le pilote WireGuard font leur propre
cryptographie : ils ne sont pas des bibliothèques du projet.

Les générateurs `rand` de `quinn-proto` et de `tungstenite` servent à leur
protocole (identifiants de connexion, masques WebSocket). Aucun secret du projet
n'en vient ; `deny.toml` ne les contrôle pas.

## Alternatives

- **Garder plusieurs fournisseurs** : aucune règle ne dit alors lequel fait foi, et
  chacun se met à jour et s'audite à part.
- **wolfSSL maintenant** : sa bibliothèque Rust est jugée trop jeune.
- **Remplacer aussi BLAKE3 et BoringTun** : renumérotation de tous les clients d'un
  côté, abandon de `defguard_wireguard_rs` de l'autre, sans gain de sécurité.

## Consequences

- **Compatibilité.** Les clés et les signatures existantes restent valides : même
  algorithme, même format de clé privée développée. Les tests vérifient des
  vecteurs produits par `fips204` 0.5.2. Aucune clé n'est à refaire.
- **Séquestre plus strict.** AWS-LC refuse un secret X25519 nul. `helios-escrow`
  l'acceptait.
- **Un défaut d'AWS-LC touche tout.** C'est le prix d'un fournisseur unique : une
  seule bibliothèque à suivre, mais aucune diversité.
- **FIPS.** Le module FIPS fourni avec `aws-lc-rs` 1.20 refuse un contexte ML-DSA
  non vide : V5 ne peut pas fonctionner avec lui. Le mode FIPS reste hors
  périmètre (ADR-001 §2) ; il demandera un module en version 5 ou plus.
- **Mise à jour.** Monter `aws-lc-rs` demande de monter `aws-lc-sys` à la version
  exacte qu'il tire, et de relire les notes de version des API `unstable`.
