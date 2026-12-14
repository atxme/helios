# B60b — conception révisée (v2), après la revue `design-review.md`

Remplace `design.md`. Les décisions du responsable du 2026-12-14 tiennent (visée par la feuille TLS servie ; D-55 dans B60b). Aucun changement de format sur le fil ni de comportement gateway.

## A. État de confiance gateway côté Orion (D-42, D-55)

### A.1 Nouvelle méthode d'`IdentityProvider`

```rust
async fn gateway_trust(&self, profile: &ClientProfile, now_unix: u64) -> Result<Option<GatewayTrust>> { Ok(None) }
```

- Implémentation par défaut `Ok(None)` : profils sans état de confiance, doubles de test. **Seul `None` autorise le repli** sur les réglages d'enrôlement (`gateway_pq_certificate`, `gateway_ca_der`), comme aujourd'hui.
- `ProtectedIdentityStore` : lit l'état **après** `promote_due` (même ouverture de magasin, un seul déchiffrement), au même `now` que la vérification de chaîne. Rend `Some(GatewayTrust)`.
- `GatewayTrust { pairs: Vec<GatewayPair>, ca_pq: … }`, avec `GatewayPair { tls_der, pq_certificate }`. Paire active = (TLS active, PQ active). Paire suivante, seulement si `now >= activation_at` et une transition est committée : `(next_tls.unwrap_or(active_tls), next_pq.unwrap_or(active_pq))`. Cas couverts : TLS seule, PQ seule, les deux, aucune.
- **Échec fermé** : si le fournisseur rend `Some`, seul cet état fait foi (racines TLS comprises). Ensemble de paires vide (révocation) ou erreur de lecture : refus, **sans repli** sur les réglages, jamais d'union avec eux.
- Jamais appelée sur le chemin `release` (borne de 2 s de D-52 préservée).

### A.2 Racines QUIC (D-55)

Les racines rustls sont les feuilles TLS des paires de `GatewayTrust` (dédoublonnées) ; `gateway_ca_der` seulement si le fournisseur rend `None`.

Horloge : la paire suivante n'existe qu'à partir de `activation_at` (aucun élargissement). Un échec de poignée de main TLS pour certificat inconnu, **tant que `now < activation_at + 30 s`** (dérive maximale du §4.5) et qu'une transition est committée, n'est pas terminal : il est retenté comme une erreur réseau. Hors de cette fenêtre, comportement actuel (terminal).

### A.3 Visée et vérification de paire (D-42)

1. `PendingChallenge` expose la feuille TLS de **sa** connexion (accesseur public sur `connection.peer_identity()`), celle qui portera la requête.
2. Paires candidates = paires de `GatewayTrust` dont la feuille TLS est celle observée. Une seule : on la vise. Deux (TLS partagée, rotation PQ seule) : on vise d'abord la dernière PQ acceptée pour ce profil (mémo en mémoire du processus, par profil), sinon la suivante ; sur un `rejected` (marqueur typé, pas de l'analyse de texte), bascule **immédiate** vers l'autre, sans le délai de 11 s, au plus une visée par paire et par séquence ; les 3 tentatives restent plafonnées (et la gateway limite à 8 par identité et par minute).
3. Vérification de la réponse dans `aether` : au lieu d'une feuille épinglée unique, `verify` reçoit la **paire visée** et exige (a) `empreinte(response.certificate) == request.gateway_certificate_fingerprint`, (b) que cette feuille PQ soit celle de la paire visée, chaîne sous la `CA-PQ` de l'état, (c) que la feuille TLS observée soit celle de la paire. L'ensemble ne sort pas d'`orion-core`.
4. Mémo : après un commit vérifié, la PQ acceptée devient la préférée du profil.

### A.4 Contrat (à valider par le responsable ; précision, pas affaiblissement)

§3.3, remplacer :
> La gateway présente un certificat X.509 auto-signé. Orion le vérifie avec le certificat public épinglé dans le profil et avec `server_name`.

par :
> La gateway présente un certificat X.509 auto-signé. Orion le vérifie avec `server_name` et contre les certificats TLS que son état de confiance autorise à l'instant : celui de la paire active et, à partir de `activation_at`, celui de la paire suivante ([spécification de rotation](ROTATION-CERTIFICATS.md)). Un état de confiance révoqué ou illisible fait refuser la connexion ; Orion ne retombe jamais sur le certificat d'enrôlement.

§13 étape 7, après « l'autorisation de son empreinte dans l'état actif/suivant du profil » ajouter :
> — la feuille PQ de la réponse doit être celle que la requête a visée, et appartenir, avec la feuille TLS présentée par la connexion, à une même paire autorisée. Orion vise la paire dont il a observé la feuille TLS ; si les deux paires partagent cette feuille, il vise d'abord la dernière acceptée puis l'autre, sur `rejected`, sans attendre.

Fiches D-42 et D-55 : `code+contrat`.

## B. Renégociation à l'activation d'une identité cliente (D-37)

1. Le reçu installé enregistre l'**empreinte de la feuille PQ cliente présentée** à la négociation.
2. Nouvelle méthode d'`IdentityProvider` (défaut `Ok(None)`) : empreinte PQ de l'identité qui serait présentée à `now` (après la règle de promotion : suivante **committée** et `now >= activation_at` ; jamais une demande en attente).
3. `VpnController::poll_renewal`, **après** le retour sur `receipt.expired` et en respectant `next_attempt` : si l'empreinte « présentée à `now` » diffère de celle du reçu, renouvellement avec `RenewalTrigger::IdentityActivation`, par `renewal_path(tunnel_mtu, profile)` (QUIC dans le tunnel, ou port public sur lien étroit). Pas de drapeau « une fois » : le déclencheur reste vrai jusqu'à ce qu'un renouvellement réussisse ; les échecs suivent la temporisation existante (1, 2, 4, 8, 15 min). Si l'échéance de 80 % est due en même temps, un seul renouvellement (`renewing`).
4. Coût : la lecture passe par un cache en mémoire du contrôleur, rafraîchi au plus toutes les 60 s hors verrou du reçu ; aucune lecture du magasin à chaque tick ; jamais sur `release`.
5. Déconnecté à `activation_at` : rien ; la connexion suivante promeut et présente la nouvelle identité.
6. Contrat §12.3, liste « Orion renégocie également sur événement » :
   - retirer « changement de réseau détecté par le poste » et « incident déclaré par l'opérateur » ;
   - remplacer « rotation de l'identité cliente » par « activation (`activation_at`) d'une identité cliente renouvelée ; en cas d'échec, le renouvellement suit le calendrier des autres (1, 2, 4, 8 puis 15 minutes) et le même chemin (port public sur lien étroit, §7.6) » ;
   - ajouter après la liste : « Un changement de réseau ou un incident côté gateway se manifeste par le vieillissement du handshake ci-dessous ([§12.5](#125-redémarrage-de-la-gateway)). »
   Note dans la fiche : la décision citait §12.4, la bonne référence est §12.5 (décision non réécrite).
7. Limite connue à consigner dans la fiche (pas de correction sans décision) : la libération à la déconnexion signe avec l'identité du reçu sans promouvoir ; après `not_after` de l'ancienne identité, elle est refusée et la récupération gateway à 300 s prend le relais.

## C. Tests exigés

D-42/D-55 : une feuille TLS active seule ; rotation TLS seule, PQ seule, les deux ; TLS partagée avec bascule immédiate sur `rejected` et mémo ; état révoqué (refus, pas de repli) ; erreur de lecture d'état (refus) ; `not_after - 1`, `not_after`, `not_after + 1` (lecture après promotion) ; fournisseur `None` (repli sur les réglages, comportement actuel) ; échec TLS dans la fenêtre `activation_at + 30 s` non terminal, hors fenêtre terminal ; `verify` refuse une PQ hors paire visée ou une TLS d'une autre paire ; la feuille TLS lue est celle de la connexion qui envoie la requête ; `release` n'appelle pas `gateway_trust`.

D-37 : les dix tests de la revue (`design-review.md`, « Tests à exiger (D-37) »), en temps virtuel.

## D. Découpage

1. T1 — D-55 + A.1 : `GatewayTrust`, méthode du fournisseur, racines QUIC, fenêtre d'horloge, contrat §3.3.
2. T2 — D-42 : accesseur TLS, visée, mémo, marqueur `rejected`, `verify` à paire dans `aether`, contrat §13 étape 7.
3. T3 — D-37 : empreinte au reçu, méthode du fournisseur, déclencheur dans `poll_renewal`, cache, contrat §12.3.

Implémenteurs Sonnet (intégration multi-crates, confiance et crypto), relecteur Sonnet distinct par tâche, régression complète à la fin, fusion dans la branche dédiée.
