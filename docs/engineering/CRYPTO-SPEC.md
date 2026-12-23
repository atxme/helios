# CRYPTO-SPEC — Spécification cryptographique

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document fixe
les algorithmes, les clés, les octets signés et les dérivations. Il ne raconte
pas l'enchaînement des messages ([SDD-SEQ-03](SDD.md#2-séquences)) ni leur
transport ([ICD](ICD.md)).

Couverture : la négociation, l'enrôlement, les signatures éditeur et les coffres
sont décrits **à l'octet**. Les objets du cycle de vie des certificats sont
seulement recensés (§7) ; leurs octets restent dans
[ROTATION](../specification/ROTATION-CERTIFICATS.md).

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

Trois réserves, au [registre des écarts](REPRISE.md#4-registre-des-écarts) :
ECA-16 (réamorçage non garanti avant une clé privée), ECA-17 (secrets de session
TLS du port public tirés par `ring`), ECA-18 (deux versions d'AWS-LC dans un même
binaire).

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
| CRY-KEY-10 | émetteur délégué et clé de service d'Astra | Astra | état d'Astra (ECA-09 pour l'émetteur) | bornée par la délégation |
| CRY-KEY-11 | éditeur, Ed25519 et ML-DSA-65 | poste éditeur | hors ligne | une époque |
| CRY-KEY-12 | séquestre X25519 | poste opérateur | jamais sur la gateway | jusqu'à remplacement |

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

## 7. Cycle de vie des certificats

Chaque ligne est un objet signé en ML-DSA-87 sous le contexte indiqué, préfixe
`helios-` omis. La liste est fermée : un type absent n'est pas signable.

| Contexte | Objet |
| --- | --- |
| `trust-base-state-v5` | état de confiance de départ |
| `gateway-bootstrap-request-v5` | amorçage d'une gateway |
| `gateway-certificate-request-v5` | demande de certificat de gateway |
| `gateway-identity-transition-v5` | transition d'identité de gateway |
| `gateway-identity-transition-abort-v5` | annulation de cette transition |
| `client-certificate-rotation-request-v5` | demande de génération suivante |
| `client-certificate-stage-authorization-v5` | autorisation de dépôt du candidat |
| `gateway-certificate-stage-receipt-v5` | reçu de la gateway |
| `client-certificate-rotation-grant-v5` | accord final |
| `client-certificate-stage-commit-v5` | validation du candidat, par les deux clés |
| `expired-client-certificate-recovery-request-v5` | récupération d'une identité expirée |
| `astra-credential-binding-v5` | liaison d'une clé matérielle |
| `astra-credential-approval-request-v5` | ancienne demande d'approbation, encore décodable |
| `astra-renewal-approval-v5` | approbation de renouvellement |
| `astra-issuer-authorization-v5` | délégation d'émission |
| `in-tunnel-trust-update-request-v5` | demande de mise à jour de confiance |
| `trust-update-transaction-manifest-v5` | manifeste d'une mise à jour |
| `trust-update-chunk-v5` | fragment d'une mise à jour |
| `orion-trust-update-document-v5` | mise à jour hors ligne |
| `astra-certificate-status-v5` | statut d'un certificat |
| `astra-certificate-status-query-v5` | requête de statut |
| `astra-signer-request-v5` | demande au poste opérateur |
| `certificate-service-rollback-authorization-v5` | retour de service temporaire |
| `ca-transition-v5` | remplacement de `CA-PQ`, deux signatures |
| `client-tls-ca-transition-v5` | remplacement de `CA-TLS` |
| `astra-service-key-transition-v5` | remplacement de la clé de service, trois signatures |
| `astra-service-key-emergency-replacement-v5` | remplacement d'urgence |
| `certificate-emergency-revocation-v5` | révocation |

Domaines qui ne sont **pas** des contextes ML-DSA : défis WebAuthn
(`astra-client-renewal-approval-v5`, `astra-expired-recovery-approval-v5`,
`astra-rotation-campaign-approval-v5`), empreintes
(`astra-issuance-policy-v1`, `astra-webauthn-assertion-fingerprint-v5`,
`key-negotiation-ca-fingerprint-v5`), chaînage de l'audit (`astra-audit-v5`) et
clé de jeton (`astra-capability-token-v1`).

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
