# CRYPTO-SPEC — Spécification cryptographique

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document fixe
les algorithmes, les clés, les octets signés et les dérivations. Il ne raconte
pas l'enchaînement des messages ([SDD-SEQ-03](SDD.md#2-séquences)) ni leur
transport ([ICD](ICD.md)).

Couverture : la négociation, l'enrôlement, les adresses de tunnel, les
certificats, les signatures éditeur et les coffres sont décrits **à l'octet**.

Les §5, §6 et §8 ont été relus contre les encodeurs du code au commit `aef81fb4` :
`crates/aether/src/key_negotiation/` (`authentication.rs`, `derivation.rs`,
`enrollment.rs`) et `crates/aether/src/sig.rs`. L'ordre, les types et les
longueurs y sont identiques.

Notations : `||` concatène ; `x:u32` est un entier gros-boutiste ; `x:32` une
suite de 32 octets ; `len(x)` la longueur en octets.

## 1. Algorithmes

| ID | Usage | Algorithme | Tailles (octets) |
| --- | --- | --- | --- |
| CRY-01 | tunnel | WireGuard : X25519, ChaCha20-Poly1305, BLAKE2s, PSK de 32 octets | |
| CRY-02 | secret post-quantique du PSK | ML-KEM-1024 (FIPS 203) | clé publique 1568, chiffré 1568, secret 32 |
| CRY-03 | signature de la négociation et des certificats | ML-DSA-87 pur (FIPS 204), contexte non vide | clé publique 2592, clé privée 4896, signature 4627 |
| CRY-04 | signature des livraisons | Ed25519 **et** ML-DSA-65, les deux exigées | |
| CRY-05 | dérivation du PSK | HKDF-SHA-512 | sortie 32 |
| CRY-06 | engagement et preuves par clé partagée | HMAC-SHA-256 | 32 |
| CRY-07 | empreintes | SHA-256 | 32 |
| CRY-08 | coffres et séquestre | AES-256-GCM, nonce aléatoire de 12 octets, étiquette de 16 | clé 32 |
| CRY-09 | transport de la négociation | TLS 1.3 dans QUIC, certificats ECDSA P-256 | |
| CRY-10 | canal privé d'Astra | TLS 1.3, certificats mutuellement épinglés | |
| CRY-11 | présence de l'opérateur | FIDO2 / WebAuthn, ECDSA P-256 | |

ML-DSA-65 et ML-DSA-87 servent deux domaines séparés. Une clé, une signature ou
un contexte de l'un n'est jamais accepté par l'autre.

**TLS n'est pas post-quantique.** Il protège le transport et filtre les
inconnus. L'authentification qui compte est ML-DSA-87 ; la confidentialité dans
la durée vient de ML-KEM, dont le résultat entre dans le PSK.

## 2. Aléa

| Règle | Valeur |
| --- | --- |
| source | CTR-DRBG-AES-256 d'AWS-LC, amorcé par le système, sans fonction de dérivation |
| porte unique | `aether::random` ; aucun autre appel direct dans le code du protocole |
| réamorçage | toutes les 4096 générations, et après un `fork` ou une reprise d'instantané |
| échec | l'opération échoue sans produire d'octet ; aucun générateur de remplacement |
| valeur nulle | un identifiant, un nonce ou un défi entièrement nul est refusé à la réception |

Le réamorçage avant chaque clé privée n'est pas exigé (V5 §4.3).

AWS-LC est le seul fournisseur cryptographique, en une seule version ; les
exceptions sont dans l'[ADR-009](../adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md).

## 3. Inventaire des clés

| ID | Clé | Créée par | Conservée | Durée |
| --- | --- | --- | --- | --- |
| CRY-KEY-01 | WireGuard de la gateway | gateway | coffre scellé par le TPM, séquestre chiffré | jusqu'à remplacement |
| CRY-KEY-02 | WireGuard du poste | poste | coffre du profil | celle du profil |
| CRY-KEY-03 | TLS et ML-DSA-87 du poste | poste | coffre du profil | une génération |
| CRY-KEY-04 | TLS et ML-DSA-87 de la gateway | gateway | coffres « actif » et « suivant » | une époque |
| CRY-KEY-05 | ML-KEM éphémère | poste | mémoire | une transaction ; effacée après décapsulation |
| CRY-KEY-06 | PSK `ml_kem` | les deux | mémoire et plan de données | PAR-08 ou PAR-09 |
| CRY-KEY-07 | PSK statique | exploitant | coffre des deux côtés | jusqu'à remplacement |
| CRY-KEY-08 | X25519 d'invitation | poste opérateur | fichier privé | détruite à l'usage, à la révocation ou à l'échéance |
| CRY-KEY-09 | `CA-PQ`, `CA-TLS` | poste opérateur | coffre d'autorité | jusqu'à rotation |
| CRY-KEY-10 | émetteur délégué et clé de service d'Astra | Astra | état d'Astra : émetteur chiffré sous CRY-KEY-13, clé de service en fichier `0600` | bornée par la délégation |
| CRY-KEY-11 | éditeur, Ed25519 et ML-DSA-65 | poste éditeur | hors ligne | une époque |
| CRY-KEY-12 | séquestre X25519 | poste opérateur | jamais sur la gateway | jusqu'à remplacement |
| CRY-KEY-13 | chiffrement de l'émetteur délégué | `heliosd`, par dérivation | `/run`, en mémoire | celle du secret TPM |

### 3.1 Effacement en mémoire

| Secret | Effacé |
| --- | --- |
| clé privée ML-KEM éphémère | après décapsulation, avant la dérivation |
| secret partagé ML-KEM | après `HKDF-Extract`, avant `HKDF-Expand` |
| clé intermédiaire HKDF (`PRK`) | après `HKDF-Expand` |
| PSK négocié, côté Orion | à la déconnexion, au remplacement, à la limite, à la désinstallation |
| PSK négocié, côté gateway | au retrait du slot, quelle qu'en soit la cause |
| PSK précédent, gardé pour restauration | à la signature du commit, ou après restauration |
| PSK statique en mémoire | à l'arrêt du processus |
| clé HMAC de l'engagement statique | après calcul, des deux côtés |
| clés privées ouvertes par le TPM | à l'arrêt du processus |

## 4. Conventions de signature

### 4.1 Règles communes

1. Le message signé est binaire. Le JSON transporté n'est jamais signé tel quel,
   sauf le document `.orion`, signé sous sa forme JCS (RFC 8785).
2. Chaque type a un domaine ASCII. Il est passé comme contexte externe ML-DSA
   **et** placé en tête du message. HashML-DSA et le contexte vide sont refusés.
3. Un champ variable est précédé de sa longueur `u32`.
4. Un champ optionnel vaut `0`, ou `1 || len:u32 || octets`.
5. Une seule représentation est admise : base64 standard avec bourrage,
   hexadécimal minuscule, nom de serveur en ASCII minuscule sans point final
   (1 à 253 octets), noms en UTF-8 NFC (255 octets au plus).

```text
text_key(k)  = 44:u32 || base64(k)
text_hash(h) = 64:u32 || hex(h)
```

### 4.2 Modes

| Mode | Octet |
| --- | --- |
| `static_psk` | `0x01` |
| `ml_kem` | `0x02` |

Toute autre valeur est refusée. L'ordre numérique est l'ordre des planchers.

## 5. Négociation v5

### 5.1 Certificat PQ (version 2)

Domaine `helios-key-negotiation-pq-certificate-v2`.

```text
domaine || version:u16 || serial:16 || role:u8
|| len(subject):u32 || subject || len(issuer):u32 || issuer
|| text_key(wireguard_public_key)
|| len(ml_dsa_87_public_key):u32 || ml_dsa_87_public_key
|| not_before_unix:u64 || not_after_unix:u64
```

Empreinte : SHA-256 de ces octets, suivis de `len(signature):u32 || signature`.

Vérification : version, série non nulle, rôle, sujet et clé WireGuard attendus,
validité en cours, durée au plus PAR-26 (ECA-04), forme de la clé, signature de
`CA-PQ`. Un certificat de gateway auto-signé est refusé.

### 5.2 Requête

Domaine `helios-key-negotiation-pq-request-v5`.

```text
domaine || protocol_version:u16 || server_challenge:32 || transaction_id:16
|| mode:u8
|| text_key(client_wg_public_key) || text_key(gateway_wg_public_key)
|| len(server_name):u32 || server_name
|| text_hash(gateway_certificate_fingerprint)
|| client_nonce:16 || timestamp_unix:u64
|| optional(kem_public_key) || optional(static_psk_commitment)
|| text_hash(certificate_fingerprint)
```

`kem_public_key` est présent si et seulement si le mode est `ml_kem` ;
`static_psk_commitment` si et seulement s'il est `static_psk`.

### 5.3 Réponse

Domaine `helios-key-negotiation-pq-response-v5`.

```text
domaine || protocol_version:u16 || transaction_id:16 || server_challenge:32
|| selected_mode:u8
|| text_key(gateway_wg_public_key) || text_key(client_wg_public_key)
|| gateway_nonce:16 || optional(kem_ciphertext)
|| confirmation_timeout_secs:u32 || psk_lifetime_secs:u32
|| text_hash(certificate_fingerprint)
```

`psk_lifetime_secs` vaut 86400 en `ml_kem` et 0 en `static_psk`. Orion refuse
toute autre valeur, et un délai de confirmation hors de PAR-31.

### 5.4 Confirmation et commit

Domaines `helios-key-negotiation-pq-confirmation-v5` et
`helios-key-negotiation-pq-commit-v5`, même forme :

```text
domaine || protocol_version:u16 || server_challenge:32 || transaction_id:16
```

### 5.5 Libération dans le tunnel

Domaine `helios-key-negotiation-pq-in-tunnel-release-v5`.

```text
domaine || protocol_version:u16 || installed_transaction_id:16
|| client_wg_public_key:32 || gateway_wg_public_key:32
|| certificate_fingerprint:32
```

Ni défi ni horodatage : l'identifiant de la transaction installée rend une
ancienne libération sans effet.

### 5.6 Engagement du PSK statique

```text
HMAC-SHA-256(static_psk,
  "helios-static-psk-commitment-v5"
  || transaction_id:16 || client_nonce:16 || server_challenge:32
  || text_key(client_wg_public_key) || text_key(gateway_wg_public_key))
```

Comparé en temps constant. Le PSK statique fait exactement 32 octets et est posé
tel quel, sans dérivation.

### 5.7 Dérivation du PSK `ml_kem`

```text
salt = server_challenge:32 || transaction_id:16 || client_nonce:16 || gateway_nonce:16
PRK  = HKDF-Extract-SHA-512(salt, secret_ml_kem:32)
info = "helios-key-negotiation-psk-v5"
       || protocol_version:u16 || mode:u8 || timestamp_unix:u64
       || len(server_name):u16 || server_name
       || 44:u16 || base64(client_wg_public_key)
       || 44:u16 || base64(gateway_wg_public_key)
PSK  = HKDF-Expand-SHA-512(PRK, info, 32)
```

Les longueurs sont ici des `u16`, et non des `u32` comme dans les signatures.
L'horodatage est celui de la requête, des deux côtés.

### 5.8 Contrôles d'entrée

La clé d'encapsulation et le chiffré ML-KEM passent les contrôles de FIPS 203 ;
les clés et signatures ML-DSA ceux de FIPS 204. Une longueur correcte ne suffit
pas, et une valeur non canonique est refusée, jamais corrigée.

## 6. Enrôlement

### 6.1 Invitation

Domaine `helios-key-negotiation-enrollment-invitation-v5`, signée par `CA-PQ`.

```text
domaine || format_version:u16 || protocol_version:u16 || invitation_id:16
|| gateway_wg_public_key:32 || gateway_certificate_fingerprint:32
|| len(server_name):u32 || server_name
|| len(operator_ca_public_key):u32 || operator_ca_public_key
|| wireguard_proof_public_key:32
|| not_before_unix:u64 || not_after_unix:u64
|| minimum_mode:u8 || allow_readmission:u8
```

### 6.2 Demande

Domaine `helios-key-negotiation-enrollment-request-v5`, auto-signée par la clé
ML-DSA-87 du poste.

```text
domaine || format_version:u16 || protocol_version:u16
|| invitation_id:16 || invitation_fingerprint:32
|| request_id:16 || timestamp_unix:u64
|| len(requested_name):u32 || requested_name
|| client_wg_public_key:32
|| len(tls_csr_der):u32 || tls_csr_der
|| len(client_ml_dsa_87_public_key):u32 || client_ml_dsa_87_public_key
|| wireguard_proof:32
```

### 6.3 Preuve de possession WireGuard

WireGuard ne signe pas. Le poste prouve sa clé avec la clé X25519 propre à
l'invitation, jamais avec celle de la gateway :

```text
Z = X25519(client_wg_private_key, wireguard_proof_public_key)
wireguard_proof = HMAC-SHA-256(Z,
  "helios-key-negotiation-wireguard-pop-v5"
  || invitation_fingerprint:32 || request_id:16 || client_wg_public_key:32
  || SHA-256(tls_csr_der):32 || SHA-256(client_ml_dsa_87_public_key):32
  || len(requested_name):u32 || requested_name)
```

Un `Z` tout nul est refusé. L'empreinte d'une invitation ou d'une demande est le
SHA-256 de ses octets signés, suivis de `len(signature):u32 || signature`.

### 6.4 Document `.orion`

Domaine `helios-key-negotiation-orion-document-v5`, signé par `CA-PQ` :
`domaine || len(jcs):u32 || jcs`, où `jcs` est la forme RFC 8785 du document
sans son champ `operator_signature`.

### 6.5 Adresses de tunnel

Pour la clé publique brute `pk` et le numéro d'essai `n`, qui part de 0 :

```text
v4(n)  = 100.64.0.0/10 | (LE32(BLAKE3(pk || n:u32le)[0..4]) mod 2^22)
iid(n) = BE64(BLAKE3("helios-ipam-v6-v1" || pk || n:u32le)[0..8])
v6(n)  = prefixe/64 | iid(n)
```

En IPv4, l'hôte 0 devient 1 et le dernier hôte devient l'avant-dernier. En IPv6,
les identifiants 0, 1 et `0xfdffffffffffff80` ou plus sont sautés. Un essai est
rejeté si l'adresse est déjà prise ; les deux familles comptent séparément, dans
la limite PAR-28. Vecteur : 32 octets `0x07`, `n = 0`, donnent
`iid = 0xf545e4780e887a7f`.

### 6.6 Admission signée

Domaine `helios-key-negotiation-admission-v5`, signée par `CA-PQ` (ADR-010).

```text
domaine || format_version:u16 || protocol_version:u16
|| trust_domain_id:16 || ca_epoch:u64 || gateway_wg_public_key:32
|| invitation_id:16 || request_id:16
|| len(peer_name):u32 || peer_name || peer_wg_public_key:32
|| len(tls_certificate_der):u32 || tls_certificate_der
|| len(pq_certificate_b64):u32 || pq_certificate_b64
|| allow_readmission:u8 || not_before_unix:u64 || not_after_unix:u64
```

### 6.7 Dépôt de code d'appareil

Domaine `helios-key-negotiation-code-deposit-v5`, signé par `CA-PQ` (ADR-011).

```text
domaine
|| len(invitation_signee):u32 || invitation_signee
|| len(signature_invitation):u32 || signature_invitation
|| len(mac):u32 || mac
|| len(token_hash):u32 || token_hash
```

Le code `S` (80 bits) donne par HKDF-SHA-384, sel
`helios-key-negotiation-device-code-v5` :

| Valeur | `info` | Taille |
| --- | --- | --- |
| `invitation_id` | `invitation-id` | 16 octets |
| `K`, clé des MAC | `mac` | 48 octets |
| `T`, jeton | `deposit` | 48 octets |

Les MAC de l'invitation et de la demande sont des HMAC-SHA-384 sous `K` sur
leurs octets signés, précédés d'une étiquette propre à chacun.

`invitation_signee` désigne les octets signés de l'invitation, `mac` leur
HMAC-SHA-384 sous la clé dérivée du code et `token_hash` le SHA-384 du jeton de
dépôt.

### 6.7 Réponse du guichet

Domaine `helios-key-negotiation-enrolment-answer-v5`, signée par la clé ML-DSA-87
de négociation de la gateway.

```text
domaine || empreinte_de_l'admission:32 || len(export):u32 || export
```

L'empreinte est le SHA-256 des octets signés de l'admission suivis de sa
signature préfixée par sa longueur.

## 7. Cycle de vie des certificats

Relu contre `crates/aether/src/certificates/` au commit `a254446c`.

### 7.1 Notation et empreintes

| Type | Octets |
| --- | --- |
| `u8`, `u16`, `u64` | entier gros-boutiste ; les dates sont des secondes Unix en `u64` |
| `id` | 16 octets bruts |
| `key` | clé WireGuard, 32 octets bruts |
| `fp` | empreinte SHA-256, 32 octets bruts |
| `len` | longueur `u32`, puis les octets |
| `text` | `len` d'une chaîne UTF-8 |
| `fp?` | `0`, ou `1` puis l'empreinte |
| `leaf?` | `0`, ou `1` puis l'empreinte et sa fin de validité `u64` |
| `( … )*` | éléments répétés, dans l'ordre transmis |

Chaque message commence par son domaine, écrit entre crochets ci-dessous sans le
préfixe `helios-`. Le même domaine sert de contexte ML-DSA-87. Le champ
`server_name` d'une révocation de client est la chaîne vide.

L'empreinte d'un objet signé est
`SHA-256(message || len(signature 1) || signature 1 || …)`, dans l'ordre des
signataires. Pour `GatewayCertificateRequest`, la seconde signature est
optionnelle et précédée d'un octet de présence. L'empreinte d'une clé
d'autorité est `SHA-256("helios-key-negotiation-ca-fingerprint-v5" || clé)`.

### 7.2 Signataires

| Objet | Signé par |
| --- | --- |
| `GatewayBootstrapRequest` | nouvelle clé PQ de la gateway |
| `GatewayCertificateRequest` | nouvelle clé PQ, puis la clé PQ active si elle existe |
| `GatewayIdentityTransition`, `GatewayTransitionAbort` | `CA-PQ` |
| `ClientCertificateRotationRequest` | clé PQ active, puis la nouvelle |
| `ExpiredCertificateRecoveryRequest` | clé PQ expirée, puis la nouvelle |
| `ClientCertificateStageAuthorization`, `ClientCertificateRotationGrant` | émetteur désigné par `issuer_kind` : `CA-PQ` ou clé déléguée à Astra |
| `GatewayCertificateStageReceipt` | identité active de la gateway |
| `ClientCertificateStageCommit` | clé PQ active, puis celle du candidat |
| `CaTransition` | `CA-PQ` actuelle, puis la suivante |
| `ClientTlsCaTransition`, `AstraIssuerAuthorization`, `AstraCredentialBinding` | `CA-PQ` |
| `AstraServiceKeyTransition` | clé de service actuelle, la suivante, puis `CA-PQ` |
| `EmergencyAstraServiceKeyReplacement` | nouvelle clé de service, puis `CA-PQ` |
| `EmergencyCertificateRevocation`, `CertificateServiceRollbackAuthorization`, `OrionTrustUpdateDocument` | `CA-PQ` |
| `AstraCredentialApprovalRequest`, `AstraRenewalApproval`, `AstraCertificateStatus`, `AstraSignerRequest` | clé de service d'Astra |
| `TrustUpdateRequest`, requête de statut | clé PQ active du client |
| `TrustUpdateTransactionManifest` | autorité désignée par `manifest_authority_kind` |

### 7.3 Identité de la gateway

```text
GatewayBootstrapRequest   [gateway-bootstrap-request-v5]
  format_version:u16 gateway_wg_public_key:key server_name:text
  ml_dsa_87_public_key:len

GatewayCertificateRequest   [gateway-certificate-request-v5]
  format_version:u16 trust_domain_id:id gateway_identity_epoch:u64
  gateway_wg_public_key:key server_name:text new_ml_dsa_87_public_key:len
  request_id:id created_at:u64 expires_at:u64

GatewayIdentityTransition   [gateway-identity-transition-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id ca_epoch:u64
  gateway_identity_epoch:u64 gateway_wg_public_key:key server_name:text
  active_gateway_tls_certificate_fingerprint:fp
  next_tls_certificate_fingerprint:fp?
  active_gateway_certificate_fingerprint:fp
  next_pq_certificate_fingerprint:fp? not_before:u64 activation_at:u64
  not_after:u64 reason:u8

GatewayTransitionAbort   [gateway-identity-transition-abort-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id ca_epoch:u64
  gateway_wg_public_key:key server_name:text gateway_identity_epoch:u64
  gateway_transition_fingerprint:fp aborted_at:u64 reason:u8
  campaign_fingerprint:fp
```

### 7.4 Génération d'un client

```text
ClientCertificateRotationRequest   [client-certificate-rotation-request-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id request_id:id
  gateway_wg_public_key:key server_name:text client_wg_public_key:key
  active_generation:u64 requested_generation:u64
  active_tls_certificate_fingerprint:fp active_pq_certificate_fingerprint:fp
  tls_csr_fingerprint:fp new_ml_dsa_87_public_key:len created_at:u64
  expires_at:u64

ClientCertificateStageAuthorization   [client-certificate-stage-authorization-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id ca_epoch:u64
  ca_tls_epoch:u64 issuer_kind:u8 issuer_epoch:u64
  issuer_authorization_fingerprint:fp stage_id:id request_fingerprint:fp
  renewal_authorization_fingerprint:fp gateway_wg_public_key:key
  server_name:text client_wg_public_key:key active_generation:u64
  next_generation:u64 active_tls_certificate_fingerprint:fp
  active_pq_certificate_fingerprint:fp
  next_tls_ca_certificate_fingerprint:fp next_tls_certificate_fingerprint:fp
  next_pq_certificate_fingerprint:fp issued_at:u64 stage_expires_at:u64
  not_before:u64 activation_at:u64 not_after:u64 reason:u8

GatewayCertificateStageReceipt   [gateway-certificate-stage-receipt-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id stage_id:id
  stage_authorization_fingerprint:fp request_fingerprint:fp
  renewal_authorization_fingerprint:fp gateway_wg_public_key:key
  client_wg_public_key:key active_generation:u64 staged_generation:u64
  staged_tls_certificate_fingerprint:fp staged_pq_certificate_fingerprint:fp
  persisted_at:u64 stage_expires_at:u64 active_gateway_identity_epoch:u64
  gateway_decision_epoch:u64 gateway_certificate_fingerprint:fp

ClientCertificateRotationGrant   [client-certificate-rotation-grant-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id ca_epoch:u64
  ca_tls_epoch:u64 issuer_kind:u8 issuer_epoch:u64
  issuer_authorization_fingerprint:fp request_fingerprint:fp
  renewal_authorization_fingerprint:fp stage_receipt_fingerprint:fp
  gateway_wg_public_key:key server_name:text client_wg_public_key:key
  active_generation:u64 next_generation:u64
  active_tls_certificate_fingerprint:fp active_pq_certificate_fingerprint:fp
  next_tls_ca_certificate_fingerprint:fp next_tls_certificate_fingerprint:fp
  next_pq_certificate_fingerprint:fp stage_expires_at:u64 not_before:u64
  activation_at:u64 not_after:u64 reason:u8

ClientCertificateStageCommit   [client-certificate-stage-commit-v5]
  format_version:u16 protocol_version:u16 trust_domain_id:id stage_id:id
  grant_fingerprint:fp stage_receipt_fingerprint:fp
  gateway_wg_public_key:key client_wg_public_key:key active_generation:u64
  staged_generation:u64 staged_tls_certificate_fingerprint:fp
  staged_pq_certificate_fingerprint:fp stage_expires_at:u64 committed_at:u64

ExpiredCertificateRecoveryRequest   [expired-client-certificate-recovery-request-v5]
  trust_domain_id:id astra_challenge:32 request_id:id
  gateway_wg_public_key:key server_name:text client_wg_public_key:key
  expired_generation:u64 requested_generation:u64
  expired_tls_certificate_fingerprint:fp
  expired_pq_certificate_fingerprint:fp tls_csr_fingerprint:fp
  new_ml_dsa_87_public_key:len sha256_credential_id:fp created_at:u64
  expires_at:u64
```

La demande de récupération ne porte aucun numéro de version : son domaine la distingue.

### 7.5 Autorités et délégation

```text
CaTransition   [ca-transition-v5]
  format_version:u16 trust_domain_id:id current_ca_epoch:u64
  next_ca_epoch:u64 current_ca_fingerprint:fp next_ca_public_key:len
  next_ca_fingerprint:fp not_before:u64 activation_at:u64 not_after:u64

ClientTlsCaTransition   [client-tls-ca-transition-v5]
  format_version:u16 trust_domain_id:id ca_epoch:u64
  current_ca_tls_epoch:u64 next_ca_tls_epoch:u64
  active_client_tls_ca_fingerprint:fp
  next_client_tls_ca_certificate_fingerprint:fp not_before:u64
  activation_at:u64 not_after:u64

AstraServiceKeyTransition   [astra-service-key-transition-v5]
  format_version:u16 trust_domain_id:id ca_epoch:u64
  current_service_key_epoch:u64 next_service_key_epoch:u64
  current_service_key_fingerprint:fp next_service_public_key:len
  next_service_key_fingerprint:fp not_before:u64 activation_at:u64
  not_after:u64 reason:u8

EmergencyAstraServiceKeyReplacement   [astra-service-key-emergency-replacement-v5]
  format_version:u16 trust_domain_id:id ca_epoch:u64
  current_service_key_epoch:u64 next_service_key_epoch:u64
  revoked_service_key_fingerprint:fp next_service_public_key:len
  next_service_key_fingerprint:fp revocation_epoch:u64 effective_at:u64
  reason:u8

AstraIssuerAuthorization   [astra-issuer-authorization-v5]
  format_version:u16 trust_domain_id:id ca_epoch:u64 ca_tls_epoch:u64
  gateway_wg_public_key:key server_name:text issuer_epoch:u64
  pq_issuer_public_key:len tls_intermediate_certificate_fingerprint:fp
  allowed_usage:u8 maximum_leaf_lifetime_secs:u64 policy_fingerprint:fp
  not_before:u64 not_after:u64
```

### 7.6 Approbation de l'opérateur

```text
AstraCredentialBinding   [astra-credential-binding-v5]
  format_version:u16 credential_id:len credential_public_key:len aaguid:16
  trust_domain_id:id gateway_wg_public_key:key state:u8 credential_epoch:u64
  credential_registry_epoch:u64 ca_epoch:u64 created_at:u64

AstraCredentialApprovalRequest   [astra-credential-approval-request-v5]
  format_version:u16 operation_id:id request_fingerprint:fp
  trust_domain_id:id gateway_wg_public_key:key client_wg_public_key:key
  active_generation:u64 requested_generation:u64
  credential_registry_epoch:u64 webauthn_rp_id:text webauthn_origin:text
  (credential_id:len)* created_at:u64 expires_at:u64 required_credentials:u8
  astra_service_key_epoch:u64

AstraRenewalApproval   [astra-renewal-approval-v5]
  format_version:u16 operation_id:id request_fingerprint:fp
  approval_request_fingerprint:fp credential_fingerprint:fp
  assertion_fingerprint:fp approved_at:u64 expires_at:u64
  astra_service_key_epoch:u64

AstraSignerRequest   [astra-signer-request-v5]
  format_version:u16 operation_id:id campaign_fingerprint:fp
  authority_url:text encrypted_vault_fingerprint:fp required_credentials:u8
  created_at:u64 expires_at:u64 astra_service_key_epoch:u64
```

`AstraCredentialApprovalRequest` reste décodable, mais n'est plus émis. La liste
`credential_id` n'est précédée d'aucun compte.

### 7.7 Statut, retour de service et révocation

```text
AstraCertificateStatus   [astra-certificate-status-v5]
  format_version:u16 trust_domain_id:id certificate_fingerprint:fp
  certificate_kind:u8 generation:u64 status:u8 suggested_window_start:u64
  suggested_window_end:u64 produced_at:u64 next_update:u64 status_epoch:u64
  astra_service_key_epoch:u64

CertificateServiceRollbackAuthorization   [certificate-service-rollback-authorization-v5]
  format_version:u16 trust_domain_id:id ca_epoch:u64
  gateway_wg_public_key:key server_name:text transition_fingerprint:fp
  selected_certificate_fingerprint:fp campaign_fingerprint:fp expires_at:u64

EmergencyCertificateRevocation   [certificate-emergency-revocation-v5]
  format_version:u16 trust_domain_id:id ca_epoch:u64 scope:u8
  identity_key:key server_name:text revocation_epoch:u64
  revoked_tls_leaf:leaf? revoked_pq_leaf:leaf? effective_at:u64 reason:u8
  replacement_transition_fingerprint:fp?
```

Requête de statut, sous `astra-certificate-status-query-v5` :

```text
trust_domain_id:id astra_challenge:32 request_id:id
gateway_wg_public_key:key client_wg_public_key:key certificate_fingerprint:fp
```

### 7.8 Mise à jour de confiance

```text
TrustUpdateRequest   [in-tunnel-trust-update-request-v5]
  protocol_version:u16 request_id:id trust_domain_id:id
  gateway_wg_public_key:key client_wg_public_key:key ca_epoch:u64
  ca_tls_epoch:u64 astra_service_key_epoch:u64 issuer_epoch:u64
  active_gateway_identity_epoch:u64 gateway_decision_epoch:u64
  client_identity_generation:u64
  active_gateway_tls_certificate_fingerprint:fp
  active_gateway_certificate_fingerprint:fp
  active_client_tls_certificate_fingerprint:fp
  active_client_pq_certificate_fingerprint:fp
  client_pq_certificate_fingerprint:fp base_state_fingerprint:fp

TrustUpdateTransactionManifest   [trust-update-transaction-manifest-v5]
  format_version:u16 protocol_version:u16 transaction_id:id
  trust_domain_id:id gateway_wg_public_key:key client_wg_public_key:key
  base_state_fingerprint:fp created_at:u64 expires_at:u64
  minimum_activation_at:u64 chunk_count:u16 object_count:u16 (apply_order:u8
  object_fingerprint:fp prerequisite_bitmap:u64)* manifest_authority_kind:u8
  manifest_authority_epoch:u64

OrionTrustUpdateDocument   [orion-trust-update-document-v5]
  format_version:u16 trust_domain_id:id object_count:u16 (apply_order:u8
  object_fingerprint:fp)*
```

Le document hors ligne est signé sous cette forme binaire, et non sous sa forme
JSON.

### 7.9 Valeurs hachées, jamais signées

```text
TrustUpdateChunk   [trust-update-chunk-v5]
  manifest_fingerprint:fp chunk_index:u16 chunk_count:u16
  first_object_index:u16 object_count:u16 (object_fingerprint:fp)*

AstraIssuancePolicy   [astra-issuance-policy-v1]
  format_version:u16 trust_domain_id:id gateway_wg_public_key:key
  server_name:text allowed_usage:u8 maximum_leaf_lifetime_secs:u64
  maximum_stage_lease_secs:u64 maximum_overlap_secs:u64
  renewal_start_percent:u8 scheduled_credentials:u8
  expired_recovery_credentials:u8 authority_mutation_credentials:u8

WebAuthnAssertion   [astra-webauthn-assertion-fingerprint-v5]
  authenticator_data:len client_data_json:len signature:len

AstraCredentialApprovalRequest   [astra-client-renewal-approval-v5]
  format_version:u16 operation_id:id request_fingerprint:fp
  trust_domain_id:id gateway_wg_public_key:key client_wg_public_key:key
  active_generation:u64 requested_generation:u64
  credential_registry_epoch:u64 webauthn_rp_id:text webauthn_origin:text
  (credential_id:len)* created_at:u64 expires_at:u64

ExpiredRecoveryApproval   [astra-expired-recovery-approval-v5]
  request_fingerprint:fp astra_challenge:32 expires_at:u64

AstraRotationCampaign   [astra-rotation-campaign-approval-v5]
  format_version:u16 campaign_id:id trust_domain_id:id
  gateway_wg_public_key:key server_name:text created_at:u64 expires_at:u64
  scope:u8 targets_count:u64 (certificate_kind:u8 identity_key:key epoch:u64
  generation:u64 active_tls_certificate_fingerprint:fp
  active_pq_certificate_fingerprint:fp)* reason:text requested_by:text
  policy_fingerprint:fp required_credentials:u8
```

Les trois derniers blocs donnent des **défis WebAuthn** : l'empreinte SHA-256
est la valeur que la clé FIDO2 signe. Le fragment hache l'empreinte de chaque
objet, pas l'objet complet.

`trust-base-state-v5` hache l'état de confiance complet du receveur, dans cet
ordre : gateway, `CA-TLS`, clé de service, émetteur délégué, pair client,
révocations puis statuts. L'ordre des champs est celui des fonctions `snapshot`
de `crates/aether/src/certificates/state/`. Une option absente y vaut `0`, et une
date absente vaut zéro en `u64`.

Les domaines `trust-base-state-v5` et `trust-update-chunk-v5` figurent au registre
des contextes ML-DSA du code, sans qu'aucune signature ne les emploie. Deux
autres domaines servent ailleurs : le chaînage de l'audit (`astra-audit-v5`) et la
clé des jetons de capacité (`astra-capability-token-v1`).

### 7.10 Valeurs numériques

| Champ | Valeurs |
| --- | --- |
| `issuer_kind` | 0 `CA-PQ`, 1 Astra |
| `allowed_usage` | 1 renouvellement ; aucune autre |
| `state` d'une clé matérielle | 0 active, 1 perdue, 2 révoquée |
| `reason` d'une transition ou d'une génération | 0 planifiée, 1 globale manuelle, 2 récupération de clé, 3 récupération après expiration, 4 réadmission, 5 remplacement d'urgence |
| `reason` d'une annulation | 0 opérateur, 1 remplacée |
| `reason` d'une révocation | 0 clé compromise, 1 compromission suspectée, 2 cessation, 3 remplacée |
| `scope` d'une révocation | 0 gateway, 1 client |
| `scope` d'une campagne | 0 profil Orion, 1 poste Orion, 2 certificats de la flotte, 3 chaîne complète, 4 autorités, 5 révocation d'urgence, 6 identité de gateway, 7 délégation, 8 amorçage de gateway |
| `certificate_kind` | 0 TLS gateway, 1 PQ gateway, 2 TLS client, 3 PQ client, 4 `CA-PQ`, 5 `CA-TLS`, 6 émetteur Astra, 7 clé de service |
| `status` | 0 actif, 1 à renouveler, 2 attente d'accord, 3 attente de validation, 4 déposé, 5 publié, 6 annulé, 7 recouvrement, 8 expiré, 9 révoqué, 10 attente de l'opérateur, 11 promu |
| `manifest_authority_kind` | 0 `CA-PQ`, 1 clé de service |
| `apply_order` | 0 `CA-PQ`, 1 `CA-TLS`, 2 clé de service ou émetteur, 3 transition ou annulation de gateway, 4 dépôt ou accord client, 5 révocation, 6 statut |

## 8. Signatures éditeur

```text
domaine || format_version:u32 || key_epoch:u32 || charge
```

Ce message est signé par Ed25519 et par ML-DSA-65. Les deux signatures doivent
être présentes et valides. `key_epoch` désigne une clé du trousseau compilé dans
le vérificateur. Une chaîne de la charge est précédée de sa longueur `u32`.

| Domaine | Version | Charge |
| --- | --- | --- |
| `helios-tpm-reseal-v3` | 3 | `counter:u64`, `sealed_blob_anchor:32`, `0` ou `1` suivi de `expected_pcr_digest:32` |
| `helios-firmware-recovery-v2` | 2 | `counter:u64`, `sealed_blob_anchor:32`, `secret_commitment:32`, `device_id`, `target_version` |
| `helios-wg-recovery-v1` | 1 | `counter:u64`, `gateway_public_key:32`, `0` ou `1` suivi de `expected_pcr_digest:32` |
| `helios-binary-release-v1` | 1 | `product`, `channel`, `release_sequence`, `version`, `git_commit`, `target`, nombre et liste des features, `binary_size`, `sha256:32`, `minimum_installer_version:u32` |
| `helios-bundle-v1` | 1 | `product`, `channel`, `release_sequence`, `version`, `git_commit`, `target`, `minimum_installer_version:u32`, nombre puis fichiers (`path`, `size`, `sha256:32`, `executable:u8`) |

Ed25519 est vérifié strictement : points de petit ordre et scalaire non canonique
refusés avant l'appel à AWS-LC.

## 9. Secrets au repos

### 9.1 Conteneur HVLT

```text
en-tête = "HVLT" || version:u8=1 || kdf:u8 || len(domain):u8 || len(context):u16
          || domain || context || salt:16 || nonce:12
fichier = en-tête || chiffré || étiquette:16
AAD     = "helios-vault/v1" || en-tête
context = suite de len(label):u8 || label || len(value):u32 || value
```

| `kdf` | Clé AES-256 |
| --- | --- |
| 0 | fournie telle quelle |
| 1 | refusé pour toujours |
| 2 | PBKDF2-HMAC-SHA-512, 600 000 tours, sur une passphrase |
| 3 | HKDF-SHA-256, sel du conteneur, `info` propre à l'usage |

Le sel et le nonce sont neufs à chaque écriture. Un conteneur authentifie et
nomme son objet ; il ne prouve pas qu'il est récent.

**Émetteur délégué d'Astra.** `heliosd` dérive la clé, Astra chiffre chaque clé
privée dans un conteneur HVLT :

```text
clé      = HKDF-SHA-256(secret TPM, sel vide, "helios/astra-issuer-seal/v1")
domaine  = "helios.astra.issuer-key", kdf = 0
contexte = kind ("ml-dsa-87" ou "tls") || issuer-epoch:u64 grand-boutiste
```

### 9.2 Hiérarchie d'Orion

```text
racine du poste = 32 octets aléatoires, enveloppés RSA-OAEP-SHA-256 par le TPM,
                  puis par DPAPI
registre        = HKDF-SHA-256(racine, sel vide,        "orion/registry/v1")
profil          = HKDF-SHA-256(racine, sel = profile_id, "orion/profile-root/v1")
```

Les deux enveloppes sont cumulées : perdre le TPM perd la racine. Un profil
`nomade` ajoute une clé dérivée de la passphrase par PBKDF2.

### 9.3 Coffre d'autorité

Une clé maîtresse aléatoire chiffre les clés `CA`. Chaque clé FIDO2 l'enveloppe
dans son propre emplacement, avec le secret `hmac-secret` qu'elle rend pour le
sel du coffre.

| Conteneur | Domaine | Clé |
| --- | --- | --- |
| emplacement | `helios/astra-authority-slot/v1` | `kdf` 3, `info` = `helios/astra-authority-slot-wrapping/v1` |
| charge | `helios/astra-authority-payload/v1` | `kdf` 0, clé maîtresse |

La charge est liée à l'empreinte de la table des emplacements : en ajouter ou en
retirer un sans la clé maîtresse rend le coffre illisible.

### 9.4 Séquestre HESC v2

```text
préfixe = "HESC" || 2:u8 || compteur présent:u8 || counter:u64
          || gateway_public_key:32
en-tête = préfixe || clé éphémère:32 || nonce:12
clé     = HKDF-SHA-256(X25519(éphémère, séquestre), sel vide,
          "helios-escrow-kdf-v2" || clé éphémère:32 || clé du séquestre:32)
```

Chiffrement AES-256-GCM, avec `"helios-escrow-v2" || en-tête` comme données
authentifiées. La version 1 reste utilisée pour les secrets sans contexte
WireGuard. Le séquestre n'est pas post-quantique ; la clé WireGuard qu'il
protège, elle-même X25519, ne l'est pas davantage.

## 10. Versionnement

Un changement d'octets signés, de message ou de dérivation incrémente la version
du protocole, les domaines concernés et l'ALPN. Aucune ancienne version n'est
acceptée en parallèle.

Changer un algorithme touche au moins : la ligne CRY du §1, les tailles
vérifiées, les domaines du §5 et du §7, et la réémission de tous les certificats
concernés.
