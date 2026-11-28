---
task: AUD-08
batch: B08   # partie Orion, enrôlement et admission
repo_sha: 9e32a8203eca70bb63e94a7a0e313168e8e7d92e   # tête de campagne ; le code produit est identique à la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3 (git diff fced071d..HEAD -- crates : vide), toutes les ancres s'y réfèrent
inputs:   # blobs Git ; code et contrat à fced071d, documents de campagne à la tête (HEAD)
  - {path: crates/aether-key-negotiation/src/client.rs, git_blob_or_sha256: d54f4753480871a3e2d91e292e4a5252ba79f8ba}
  - {path: crates/aether/src/key_negotiation/enrollment.rs, git_blob_or_sha256: 60101d9c6104886dcfed7f2ddaa8826214d63d26}
  - {path: crates/astra-operator/src/enrollment.rs, git_blob_or_sha256: e93ee54cf3038834f52f468cd8ba1b3fbd75b06c}
  - {path: crates/astra-operator/src/signing/enrollment.rs, git_blob_or_sha256: 080b4af89d7d32efc0239b59a823caa6046be9f4}
  - {path: crates/helios-provisioning/src/admission.rs, git_blob_or_sha256: 1e53cb645c38c04974a827e44d87e5842b9c6802}
  - {path: crates/orion-core/src/backend/controller.rs, git_blob_or_sha256: fecf6aba52b07b0cf92a3302ebfe8c9dd12a5bfa}
  - {path: crates/orion-core/src/backend/mod.rs, git_blob_or_sha256: 2a04694cf45523c62c76dc97660e8695bcedcf7a}
  - {path: crates/orion-core/src/backend/negotiation.rs, git_blob_or_sha256: f556ac18e9d90d3effa01e57e2211c2814cda721}
  - {path: crates/orion-core/src/backend/renewal.rs, git_blob_or_sha256: 52d958bc88fd28283c5c7c28a149e739c56ea9fc}
  - {path: crates/orion-core/src/backend/slot_renewal.rs, git_blob_or_sha256: 877d529a585d3862b2a7f8eed754482712c51b6d}
  - {path: crates/orion-core/src/backend/wireguard.rs, git_blob_or_sha256: 6bff1fd46163088331422714d19cda27f25d262d}
  - {path: crates/orion-core/src/enrollment.rs, git_blob_or_sha256: 5997467f4848095b836be01b2d9dad7d5cfa41e2}
  - {path: crates/orion-core/src/enrollment_draft.rs, git_blob_or_sha256: 1c1da0eae276f66acfbfcd7ee7924c9417c16871}
  - {path: crates/orion-core/src/key_negotiation.rs, git_blob_or_sha256: ab03e1f60f9def2703ed40480ed2a48176ad654c}
  - {path: crates/orion-engine/src/service/connection.rs, git_blob_or_sha256: d708f3930cb5c77f994d4a4e4c83bf71199484d3}
  - {path: crates/aether-key-negotiation/src/endpoint.rs, git_blob_or_sha256: 295bb927e8df949f14f8ddabc3530e71482c2e6e, note: "lecture partielle : lines 28-60, 100-140, 349-417 (client config, timeouts)"}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: 7285b030bb4a331b25f3fb69b0a442df5f2f1b0f, note: "lecture partielle : lines 177-204, 323-380, 540-700 (challenge, response, confirmation, commit verification)"}
  - {path: crates/aether/src/key_negotiation/mod.rs, git_blob_or_sha256: 0a9e1b8a14a8d0c2afa45ed1d9b97075f98ef3bf, note: "lecture partielle : constants and function definition lines only"}
  - {path: crates/aether/src/key_negotiation/authentication.rs, git_blob_or_sha256: d31609e76837c588269fde5388506f4b58ce5f73, note: "lecture partielle : definition lines only"}
  - {path: crates/aether/src/key_negotiation/derivation.rs, git_blob_or_sha256: 69c562fc01ce25a52c562ead8c9aa1d8ee479c11, note: "lecture partielle : definition lines only"}
  - {path: crates/aether/src/secret.rs, git_blob_or_sha256: 87c944ae50acf12f329ca0655b3a9355c9eab835, note: "lecture partielle : lines 56-110 (SecretString Drop)"}
  - {path: crates/aether/src/config.rs, git_blob_or_sha256: df4472b79ec35552623816535a0521673187cc2b, note: "lecture partielle : lines 1000-1100 (validate_peer_identities)"}
  - {path: crates/orion-core/src/config.rs, git_blob_or_sha256: e0cf6138cde65f72061ed8da1fd3ec5729dcb6a0, note: "lecture partielle : lines 45-70, 295-320, 645-665, 955-1000 (floor, upsert, validate)"}
  - {path: crates/orion-core/src/profile_import/json.rs, git_blob_or_sha256: 7268279bcaeb85476a89b64e098a758b0a34419b, note: "lecture partielle : lines 120-150, 238-270"}
  - {path: crates/orion-core/src/certificate_renewal/promotion.rs, git_blob_or_sha256: 33c2f908e03b3bb707fa90e14c23987894cc04f0, note: "lecture partielle : lines 110-160"}
  - {path: crates/orion-core/src/net_pin.rs, git_blob_or_sha256: 29371ad2a7f184ec5c5976a069d29e543bc86ed2, note: "lecture partielle : definition lines only"}
  - {path: crates/orion-core/src/backend/dryrun.rs, git_blob_or_sha256: 56298f9d821d24f33843921c98b488023cc36bc5, note: "lecture partielle : lines 56-100, 296-345"}
  - {path: crates/orion-core/src/vault/store.rs, git_blob_or_sha256: e9a60aaff31113b648e5cf2adf9c0d77ec44adea, note: "lecture partielle : lines 1065-1077"}
  - {path: crates/orion-engine/src/service/profiles.rs, git_blob_or_sha256: 70fa4554c1d9611e3f986c6cae75754d2de21448, note: "lecture partielle : lines 60-155, 600-660"}
  - {path: crates/orion-engine/src/service.rs, git_blob_or_sha256: 41add07e56157a23df38394f63384a5f72e97332, note: "lecture partielle : lines 610-640, 750-762"}
  - {path: crates/orion-engine/src/serve.rs, git_blob_or_sha256: ac3de3e64e26cc5dc914e0b0275e6dd40f4d74d2, note: "lecture partielle : lines 40-50, 118-128 (teardown)"}
  - {path: crates/orion-engine/src/service/lock.rs, git_blob_or_sha256: cfa72d9b2be9c998c7eff5f981f1837f53b696a6, note: "lecture partielle : lines 36-60, 140-160"}
  - {path: crates/helios-api/src/routes/peers.rs, git_blob_or_sha256: d20c76d175f8807aa819b57adef504e9d1750484, note: "lecture partielle : lines 100-300"}
  - {path: crates/helios-provisioning/src/certificates/staging.rs, git_blob_or_sha256: a92561b90a6d10de18df14e9de27394227ec259b, note: "lecture partielle : lines 1-90, 579-599"}
  - {path: crates/helios-provisioning/src/session.rs, git_blob_or_sha256: 9fa3f4f2ade151624c3d412ac6d5172af6bea580, note: "lecture partielle : lines 1-80 (legacy provisioning session; not the v5 path)"}
  - {path: crates/helios-provisioning/src/certificates.rs, git_blob_or_sha256: 6d675a726b177a7ffd79f9541f63d198e936bfcc, note: "lecture partielle : lines 1-60, function list"}
  - {path: crates/heliosd/src/key_negotiation/transaction.rs, git_blob_or_sha256: ab2fd13388450b9dab1570c5742824669edb7e01, note: "lecture partielle : lines 336-356"}
  - {path: crates/heliosd/src/key_negotiation/protocol.rs, git_blob_or_sha256: 9cd923a272fc86aa7ee38895071befef2e451ad8, note: "lecture partielle : lines 17-42, 796-818"}
  - {path: crates/heliosd/src/certificates/service.rs, git_blob_or_sha256: d88b8ade1740dd65964dd0c5e6f02cd510bf643e, note: "lecture partielle : lines 118-200"}
  - {path: crates/orion-core/src/provisioning.rs, git_blob_or_sha256: f6647c7669e4789b21d16fa3b4ff10c60eee7cde, note: "lecture partielle : lines 1-30 (legacy, header only)"}
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed, note: "lignes 1037-1193, 1653-1765, 1810-2046, 2120-2175, 2177-2386, 2532-2621 lues directement ; reste via l'index revu"}
  - {path: formal/specification/audit/aud-01/clauses-01-10.yaml, git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87}
  - {path: formal/specification/audit/aud-01/clauses-11-15.yaml, git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8}
  - {path: formal/specification/audit/aud-01/README.md, git_blob_or_sha256: b69d5b85556468f60831c3da136d22ec8d517e23, note: "encadré de réserves"}
  - {path: formal/specification/audit/aud-01/README-11-15.md, git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d, note: "encadré de réserves"}
  - {path: formal/governance/tools-pin/RESULT-HEADER.md, git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5}
  - {path: formal/governance/OPEN-QUESTIONS.md, git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf, note: "Q-01, Q-02, Q-07, Q-08"}
  - {path: formal/specification/audit/aud-07/AUD-07.md, git_blob_or_sha256: 3d4796e51aed965359c3e7f20c363319df53df0d, note: "§4 (P03, P10, P16, P19, P23)"}
  - {path: AGENTS.md, git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328, note: "sections Key negotiation, Identity trust and crypto"}
  - {path: formal/specification/audit/aud-08/AUD-08-gateway.md, git_blob_or_sha256: 5f2daae6029f37f797e833a416440aa08414f1b3, note: "format, D-01 à D-30"}
  - {path: formal/specification/audit/aud-08/code-map-gateway.yaml, git_blob_or_sha256: 4086c7d9184dc9702c2afeabf6bd43fb0ac0bf8a, note: "150 premières lignes et un exemple de chaque section"}
  - {path: formal/specification/audit/aud-08/REVIEW-B07.md, git_blob_or_sha256: 280d57e2e3c4c6db05ee9f62d0026b7089511782, note: "méthode du relecteur et réserves"}
  - {path: formal/specification/audit/aud-08/check_code_map.py, git_blob_or_sha256: cb4d163a0578228da715c373da159047576be32c}
  - {path: formal/specification/audit/aud-08/REVIEW-B08.md, git_blob_or_sha256: eb775c4a305795365fab3c482976dad0fd97e876, note: "revue lue en entier"}
  - {path: formal/specification/audit/aud-08/code-map-orion.yaml, note: "meta.test_files : blobs des fichiers de tests relevés par nom"}
tool: {name: python3 + PyYAML, version: "3.12.3 / 6.0.1"}
command: python3 formal/specification/audit/aud-08/check_code_map.py formal/specification/audit/aud-08/code-map-orion.yaml
bounds: n/a (audit par lecture ; aucun build, aucun test, aucun outil de preuve exécuté ; contrôle mécanique des ancres seulement)
verdict: ouverte
limits: >-
  Cartographie par lecture : exactitude mécanique des ancres, pas des résumés ni de l'exhaustivité. Tests relevés par noms, non exécutés ; les `exercises` viennent des noms sauf trois plages de corps lues. Non lus : N/enrollment/document.rs,
  trust_update, certificate_renewal (hors promotion.rs), provisioning.rs, E/service/certificates.rs, endpoint_resolution, defguard_wireguard_rs, noyau et WireGuard-NT, gateway_admin.rs, heliosd commands/peer.rs, ACCEPTANCE-CRITERIA.md. Les ids de clause du §11-§14 sont cités en §x.y:lignes.
  `calls` des fonctions sans métadonnées explicites : balayage de noms (heuristique). Aucune conformité du Rust n'est établie. Reprise : relecture indépendante de la carte contre le code.
reviewer: relecteur de REVIEW-B08 (accepté sous corrections ; corrections appliquées, re-vérification à demander)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-08 / B08 (Orion, enrôlement, admission) : carte du code client, écarts code ↔ contrat

Fichiers : `code-map-orion.yaml` (la carte, source de vérité), `check_code_map.py` (contrôle, accepte maintenant un argument fichier), ce rapport. La partie gateway est dans `AUD-08-gateway.md` (D-01 à D-30), reprise ici pour la symétrie (§11).
Tout est **constat de lecture** daté du 2026-11-28 à la révision `fced071d` : aucun build, aucun test, aucun outil de preuve n'a été exécuté ; « par lecture » vaut pour chaque phrase. Une correspondance de trace n'établit pas la conformité du Rust. Préfixes d'ancres : `K/` = `crates/orion-core/src/`, `B/` = `crates/orion-core/src/backend/`, `A/` = `crates/aether-key-negotiation/src/`, `E/` = `crates/orion-engine/src/`, `N/` = `crates/aether/src/key_negotiation/`, `P/` = `crates/helios-provisioning/src/`, `S/` = `crates/astra-operator/src/` ; `§x.y:n-m` = contrat, lignes `n-m`. Pour distinguer **appel / acquittement / effet supposé** d'une opération backend : l'appel est l'invocation de `backend.up` ou `rekey_peer`, l'acquittement est le retour `Ok` des appels `defguard` (`configure_interface`, `configure_peer`), l'effet supposé est que le noyau ou le pilote porte le PSK ; l'effet n'est jamais relu par Orion.

**Statut de revue.** Accepté sous corrections par le relecteur indépendant ([REVIEW-B08.md](REVIEW-B08.md), commit `9d997256`) ; corrections appliquées en §16, re-vérification à demander. Le relecteur indépendant contrôlera la carte contre le code ; la règle tirée de REVIEW-B07 (suivre l'appel jusqu'à sa définition avant de déclarer une `absence`) a été appliquée : les absences ci-dessous disent ce qui a été suivi et où la lecture s'arrête (« non suivi au-delà de `file:line` »).

**Statut de revue.** Accepté avec réserves par le relecteur indépendant
([REVIEW-B08.md](REVIEW-B08.md), contre-revue du commit `5d9954bc`). La
reformulation de D-40 demandée a été appliquée à l'intégration. Restent
ouverts quatre points mineurs sur des textes de points d'annulation (AP-O-56,
AP-O-14, AP-O-10) et sur `exercises_basis: body`, qui couvre aussi les appels
indirects. 97 tests ont un `exercises` déduit de leur nom, non vérifié. Tout
ce document est un constat de lecture à `fced071d` : aucun build, aucun test
exécuté, aucun backend réel. Une correspondance relevée ici n'établit pas la
conformité du Rust.

## 1. Vue d'ensemble

- **Négociation** : `K/key_negotiation.rs` (897 l.) porte `prepare` (258-485), `NegotiatedKey::confirm` (217-251), le renouvellement dans le tunnel (509-566), le `release` (696-842). Le transport est `A/client.rs` (`request_challenge`, `negotiate`, `ClientSession::confirm`). La boucle de reprise est `B/negotiation.rs` (`connect_with_key_negotiation` 93-292) ; l'état du tunnel, le reçu, le `release` et les déclencheurs sont dans `B/controller.rs` ; le renouvellement dans `B/renewal.rs` (horloge) et `B/slot_renewal.rs` ; la pose est `B/wireguard.rs` (`up` 814-940, `rekey_peer` 967-1016) derrière le trait `B/mod.rs:67-131`.
- **Moteur** (`E/service/connection.rs`) : `start_connection` (40-301) construit le puits d'événements qui élève le plancher (137-151) et lance la boucle de 3 s (275-290 : `poll_handshake` puis `poll_renewal`) ; `stop_connection` (307-334) appelle `disconnect` ; `renew_psk` (340-345) ; `raise_key_negotiation_floor` (364-398).
- **Enrôlement et admission** : `N/enrollment.rs` (objets et transcriptions), `K/enrollment.rs` (côté Orion), `K/enrollment_draft.rs` (brouillon de document), `S/enrollment.rs` (registre des invitations), `S/signing/enrollment.rs` (gestes opérateur), `P/admission.rs` (`admit_with_key_negotiation` 128-249).
- **Chiffres de la carte** : 251 fonctions (dont 11 `F-ak-*` et 21 `F-ox-*` lues de façon bornée), 24 transitions, 67 points d'annulation + 28 `.await` écartés (95 lignes `.await` du code hors tests des 6 fichiers de production concernés), 158 tests relevés (corps lus pour 61 d'entre eux : `exercises_basis: body`, les autres `name`), aucun exécuté.
- **Aucune session QUIC ne porte la vivacité** : la fermeture est explicite après le commit (`A/client.rs:76`) ; la vivacité est lue sur le plan de données (`B/mod.rs:59`, `B/controller.rs:622-675`).

## 2. Séquence client réelle, en regard du §13 (YAML `client_sequence`)

| n | Étape (code) | Ancres | Contrat |
| --- | --- | --- | --- |
| 1 | préparation : `profile.validate()`, ancres épinglées décodées, promotion locale d'identité due, identité chargée, plancher, clés WireGuard | `E/service/connection.rs:76` ; `K/key_negotiation.rs:568-640,265-275` ; `K/config.rs:310-316,731` | §13 étape 1 (2209-2218) ; aucun écart d'ordre : le plancher est testé d'abord par `validate` |
| 2 | résolution unique RFC 8305, hôte WireGuard résolu avant si différent, socket UDP épinglé par candidat | `K/key_negotiation.rs:279-281,297-317` ; `B/negotiation.rs:413-415` | §13 étape 1 |
| 3 | ouverture QUIC/TLS 1.3 : racine = CA gateway du profil seule, certificat client, ALPN, reprise désactivée ; timeout 10 s | `A/endpoint.rs:397-413` ; `A/client.rs:99-102` | §13 diagramme. Le « pin TLS » est un ancrage de CA, pas une empreinte de feuille |
| 4 | `challenge_request` puis challenge sous 5 s ; `validate_against` (version, challenge non nul, clé WireGuard et `server_name` annoncés) | `A/client.rs:143-166,184-196` ; `N/messages.rs:183-203` | §13 étape 3 |
| 5 | frontière de la course, `transaction_id`, `client_nonce`, paire ML-KEM ou engagement statique, requête, signature ML-DSA-87 | `K/key_negotiation.rs:283-297,343-407,661-671` | §13 étape 1 (dernier alinéa), étape 4 |
| 6 | envoi de la requête sur la connexion du challenge ; réponse sous 15 s | `A/client.rs:224-297` ; `K/key_negotiation.rs:424-432` | §7.2 |
| 7 | vérification : version, transaction, challenge, mode, clés, délai de confirmation dans [1,45], durée de vie exacte, chaîne PQ (auto-signée ou sous la CA-PQ), empreinte = feuille épinglée, signature | `K/key_negotiation.rs:439-448` ; `N/messages.rs:338-380,557-640` | §13 étape 7 (2298-2308) ; voir D-42 |
| 8 | décapsulation et dérivation, ou PSK statique configuré | `K/key_negotiation.rs:452-472` | §13 étape 7 |
| 9 | **pose locale** : profil temporaire `preshared_key` + `preshared_key_is_negotiated`, `prepared_at`, `backend.up` | `B/negotiation.rs:186-211,450-453` ; `B/wireguard.rs:834-890` | §13 étape 7 (2314-2320) |
| 10 | **observation** du handshake (§3) | `B/negotiation.rs:454-466,479-495` ; `B/wireguard.rs:1061-1072` | §13 étape 8 ; D-33, D-34 |
| 11 | confirmation signée, écrite, flux fermé en écriture, commit lu sous 5 s littéral | `K/key_negotiation.rs:217-241` ; `A/client.rs:38-61` | §7.3 ; D-47 |
| 12 | commit apparié (ids), **fermeture QUIC**, vérification de signature, reçu (ml_kem seulement), événement `Protection` (plancher), `Up` | `A/client.rs:62-77` ; `K/key_negotiation.rs:242-250` ; `B/negotiation.rs:213-256` ; `E/service/connection.rs:137-151,364-398` | §13 étape 9 (2335-2338), §12.1 (1745) ; D-32 |

## 3. Observation du handshake côté Orion (pendant de D-01 / D-03 / D-21)

Type exact : `Option<Duration>` rendu par `backend.last_handshake_age()` (`B/mod.rs:124`). Backend réel : `SystemTime::now().duration_since(last_handshake).ok()` ; l'époque Unix vaut `None` ; toute erreur (verrou, `read_interface_data`, pair absent) vaut aussi `None` (`B/wireguard.rs:1061-1072`) ; `read_interface_data` est dans `defguard_wireguard_rs`, non lu. Dry-run : secondes entières ; `up` (`B/dryrun.rs` 240) et `rekey_peer` (314) mettent l'âge à 0 (lu partiellement).
1. **Instant de référence** : `let prepared_at = tokio::time::Instant::now();` (`B/negotiation.rs:187`), pris après la vérification de la réponse et la dérivation du PSK, **avant** `backend.up` (450). Aucune valeur de handshake n'est lue à cet instant : il n'y a pas de lecture « avant ».
2. **Pose** : appel `backend.up` (450), acquittement `configure_interface` Ok (`B/wireguard.rs:889`) puis `configure_peer_routing` (891), effet supposé : le pair porte le PSK. La relecture (`observe_capture` 248-263) liste AllowedIPs, routes, adresses, jamais le PSK.
3. **Comparaison verbatim** (`B/negotiation.rs:486-489`) : `if matches!( backend.last_handshake_age().await, Some(age) if age <= prepared_at.elapsed() ) { return true; }`, sondée toutes les 250 ms (14, 492) jusqu'à `now + confirmation_timeout` calculé après le retour de `up` (484).
4. **Rattachement au PSK** : aucun. Ni la lecture, ni la valeur, ni la comparaison ne portent le PSK, une génération ou la transaction ; seul l'ordre temporel relie `prepared_at` à la valeur. L'âge est dérivé de l'horloge murale, comparé à une durée monotone : un recul de l'horloge murale entre le handshake et la lecture diminue `age` et peut faire passer un handshake antérieur à `prepared_at` (faux positif). Clause primaire : §13:2325 (« séquence d'observation ... a progressé depuis la pose ») ; le rapprochement avec §11.2:1601-1606 (« une correction d'horloge ne peut donner qu'un faux négatif », texte écrit pour le contrôleur gateway) est une **inférence** du producteur (D-33).
5. **Pendant de D-03** (portée réduite, D-34) : la fenêtre va de la ligne 187 à `configure_interface` (`B/wireguard.rs:889`) ; elle est bornée par l'ordre côté gateway (pose du candidat, puis réponse, §13:2294) ; un handshake d'avant `prepared_at` est exclu par la comparaison ; sur un adaptateur déjà monté `up` prend la branche « reconfiguration » (`B/wireguard.rs:868-872`) et §12.3:1965 dit que changer la configuration d'un pair ne réinitialise pas sa session ; renouvellement : retrait puis réinscription (990-993). Qu'un handshake d'ancien PSK puisse tomber dans la fenêtre dépend de la gateway ; en mode `static_psk` le candidat est égal au PSK déjà configuré (`K/key_negotiation.rs:453-457`) : la preuve ne change rien. **À observer sur cible** : résolution de `last_handshake`, effet de `configure_interface` sur la session d'un adaptateur déjà monté (tentatives 2 et 3), valeur lue pendant `read_interface_data` en échec, saut d'horloge.
Pendant de D-21 : contrairement à la gateway (une seule lecture), Orion attend en boucle de 250 ms jusqu'à l'échéance (`B/negotiation.rs:479-495`). Renouvellement : `prepared_at` est pris avant `rekey_peer` (`B/slot_renewal.rs:123,130`), même attente (134) ; l'effet du retrait/réinscription sur `last_handshake` n'est pas visible dans les fichiers lus.

## 4. Chemins d'échec et reprise (YAML `client_failure_paths`, §11.4, §11.5, §12.5)

Boucle : `KEY_NEGOTIATION_ATTEMPTS = 3` (`B/negotiation.rs:31`), `KEY_NEGOTIATION_RETRY_DELAY = 11 s` (40), sommeil de 11 s **entre** deux tentatives seulement (155-157, 270-272), erreurs terminales par recherche de sous-chaîne dans le message rendu (50-66). **Ce que fait le code : 11 secondes**, pas deux ; le commentaire du code (20-23, 33-39) le justifie par le repos de 10 s de la gateway ; le §12.5:2156-2163 dit onze, le §11.4:1660-1661 dit deux (Q-02, D-31). Réparation par handshake vieilli : au plus `STALE_RENEGOTIATIONS_ALLOWED = 3` (24), compteur remis à zéro par un handshake frais seulement (`B/controller.rs:633`), chaque renégociation étant la boucle de 3 tentatives.

| Point d'échec | PSK local / tunnel après l'échec | Mécanisme et reprise |
| --- | --- | --- |
| préparation (identité, résolution, QUIC 10 s, challenge 5 s) | rien posé ; adaptateur intact | connexion lâchée par `Drop` ; boucle 3 × 11 s |
| après la requête (réponse 15 s, `Rejected`, réponse invalide) | rien posé localement | idem ; la gateway agit sur la fermeture |
| `backend.up` en échec | indéterminé (interface créée, configuration échouée) ; adaptateur monté | `NegotiatedKey` lâchée, aucune restauration du PSK précédent (`B/negotiation.rs:450-453`) |
| pas de handshake sous `confirmation_timeout` | **PSK candidat reste posé** (journal 285-289) | idem, 11 s |
| écriture ou lecture du commit (5 s) en échec, ou `verify` du commit en échec **après** la fermeture QUIC (`A/client.rs:76`, `K/key_negotiation.rs:242-244`) | PSK candidat reste ; pas de reçu, pas d'événement `Protection` (plancher inchangé), pas de `Up` | idem, 11 s ; la gateway a committé ou signé (§11.5) ; le journal affirme pourtant « La gateway a restauré son slot précédent » (266, D-38, D-32) |
| annulation (`abort_task`) | selon la fenêtre (§9) | `JoinHandle::abort` (`B/controller.rs:845-847`) ; aucune garde dans le chemin initial |
| 3 tentatives épuisées | PSK du dernier essai posé ; état `Failed` ; adaptateur monté | `B/controller.rs:472-486` ; reconnexion manuelle |
| renouvellement en échec | `RestorePrevious` réinscrit l'**ancien** PSK (`B/slot_renewal.rs:59-98`) : conforme pour « pas de handshake » (§12.3:1988-1992), écart pour un `confirm` en échec (commit perdu, D-39) | repli 1, 2, 4, 8 puis 15 min (`B/renewal.rs:88-93`) |

## 5. Renouvellement et `release` (YAML `renewal_and_release`)

- **Déclencheurs** : durée 80 % de 24 h = 69120 s (`N/mod.rs:96,111-116`, `B/renewal.rs:55-67`), volume 80 % de 100 GiB (`N/mod.rs:105,119-121`, `B/renewal.rs:68-80`), manuel (`B/controller.rs:783-801`) ; cadence 3 s (`E/service/connection.rs:33`). L'horloge démarre à la création du reçu, après la vérification du commit (`B/controller.rs:313-331`, `B/renewal.rs:29`) : D-35.
- **Canal** : renouvellement dans le tunnel, socket liée à la VIP, hôte de `heliosd_url` littéral dans les AllowedIPs, port de négociation, sans repli (`K/key_negotiation.rs:509-566,307-317`) ; `release` dans le tunnel en HTTP (696-842) ; première négociation et réparation par handshake vieilli : port public.
- **PSK courant pendant un renouvellement** : le reçu garde l'ancien profil ; `rekey_peer` retire puis réinscrit le pair avec le **nouveau** PSK (`B/wireguard.rs:989-994`) avant toute preuve ; l'ancien profil est tenu par `RestorePrevious` armé avant (`B/slot_renewal.rs:124-133`). Jamais deux PSK dans la configuration du pair.
- **Construction du `release`** : réglages et `heliosd_url` requis, `tunnel_routed_address` avant toute signature, identité chargée, `authenticate_release` (`K/key_negotiation.rs:701-736`), sans challenge ni horodatage ; envoi : `reqwest` à 2 s de délai total, sans proxy, sans redirection, succès seulement sur 204 (681,751-786).
- **Ordre au démontage (ce que fait le code)** : `abort_task` (563) → reçu retiré (564) → envoi du `release`, au plus 2 s, échec journalisé « PSK release requested without confirmation » (575, 551-557) → reçu détruit en fin de `release_installed_psk` (559), `SecretString` zéroïse sa chaîne au `Drop` (`crates/aether/src/secret.rs:104-106`) → `backend.down()` (577). Cet ordre est celui du §7.5:1128-1129 (attendre, journaliser, zéroïser, démonter) ; le §12.2:1831-1833 (« release avant le démontage, puis la zéroïsation locale ») place la zéroïsation après le démontage : ambiguïté résiduelle (D-40). Les autres copies du PSK (configuration du pair `defguard`) ne sont pas zéroïsées par du code Orion lu.
- Pas de `release` : `static_psk` (reçu non stocké, `B/negotiation.rs:218-235`), changement de profil (D-41), fenêtre post-commit sans reçu (§9).

## 6. Plancher côté Orion (YAML `floor`)

Lu : `settings.minimum_mode` (`K/config.rs:51-53,65-66`), défaut `ml_kem`, contrôlé `mode >= minimum` à la validation (310-316) et dans `prepare` (`K/key_negotiation.rs:265-267`). Élevé : événement `Protection` émis après le reçu (`B/negotiation.rs:241`) → puits du moteur (`E/service/connection.rs:143-151`) → `raise_key_negotiation_floor` : élévation en mémoire sous le verrou de configuration (389) puis `store.save_profile` (394), tâche détachée, échec seulement journalisé (395). Ne baisse jamais par ce chemin (386-388) ; `ClientConfig::upsert` garde le plancher le plus fort (`K/config.rs:957-987`). Aucun chemin trouvé qui l'abaisse pour un profil Helios : le seul import créant un profil Helios est le document signé v5, qui refuse tout `mode` ou `minimum_mode` autre que `ml_kem`, plancher maximal (`K/profile_import/json.rs:258-264`) ; l'ancien D-46 est retiré (§16). Commit perdu : plancher inchangé, conforme au tableau §11.5:1672-1680.

## 7. Enrôlement et admission (YAML `enrollment`)

| Étape | Vérifié | Consommé | Persisté |
| --- | --- | --- | --- |
| invitation (`S/signing/enrollment.rs:87-161`) | credentials, feuille gateway sous CA-PQ, id inédit | rien | enregistrement `issued` + clé de preuve X25519 (`S/enrollment.rs:208-230,536-543`) **avant** le retour de l'invitation (160) |
| aperçu Orion (`K/enrollment.rs:57-72`) | forme, `minimum_mode = ml_kem`, durée ]0,24 h], `now <= not_after` ; **pas** de signature | rien | rien |
| demande (`K/enrollment.rs:224-319`) | empreinte saisie = empreinte de la clé embarquée (236), `invitation.verify` sous cette clé (243-245) ; puis clés, preuve, signature, `verify` | rien | enregistrement en attente scellé (316-317) **avant** le retour du fichier de demande (318) |
| acceptation (`S/enrollment.rs:288-347`, `S/signing/enrollment.rs:169-194`) | CA du coffre, état `issued`, fenêtre, invitation, demande, preuve WireGuard, réadmission | **l'invitation** : état `consumed`, clé de preuve retirée, écriture durable (329-343) **avant** l'ouverture du coffre et l'émission des feuilles (196-198) | `record_issued` (259-269) après émission |
| document (`K/enrollment_draft.rs:87-157`, `S/signing/enrollment.rs:278-375`) | feuille PQ sous la CA-PQ du domaine, feuille gateway, liaisons à l'invitation consommée | rien | rien |
| import (`K/enrollment.rs:415-597`) | dans l'ordre du code : empreinte CA (450), ids (457), signature (468), empreinte de la demande (471), CSR (478), feuille PQ (485), clé ML-DSA (494), clé gateway (502), nom (509), feuille gateway (520), CA de confiance (530) | rien | identité scellée (593) ; enregistrement en attente **gardé** jusqu'à `settle_enrollment` (354-359, `E/service/profiles.rs:148-153`) |
| admission (`P/admission.rs:128-249`) | deux empreintes canoniques (153-159), plancher `ml_kem` (160-162), collisions de nom et de clé (167-217), VIP de l'IPAM | rien | copie de l'appelant ; puis registre de certificats puis `apply_network` (`crates/helios-api/src/routes/peers.rs:174-185`) |

Plancher d'une nouvelle admission : `ml_kem` sans exception (`P/admission.rs:160-162,237`, défaut de l'API `peers.rs:149-151`), invitation `minimum_mode = ml_kem` (`S/signing/enrollment.rs:146`, `N/enrollment.rs:145-147`), brouillon `K/enrollment_draft.rs:132-135`, import refusé hors `ml_kem` (`K/profile_import/json.rs:258-264`).
**Unicité des empreintes TLS/PQ** (D-44) : absente de `admit_with_key_negotiation` (seuls nom et clé publique sont comparés, 167-217) et de `validate_peer_identities` (`crates/aether/src/config.rs:1004-1080`) ; présente dans le registre de certificats (`crates/helios-provisioning/src/certificates/staging.rs:25-31,579-599`, `FingerprintTaken`), atteint seulement si la gateway a un domaine de confiance (`peers.rs:211-213`). Résolution par empreinte : premier pair trouvé (`crates/heliosd/src/key_negotiation/protocol.rs:798-816`).

## 8. Lectures de confiance aux instants AUD-07 (YAML `trust_reads`)

- **P03** : racine = CA gateway du profil (`K/key_negotiation.rs:578-580`, `A/endpoint.rs:397-405`) ; validité et nom par rustls, non suivi au-delà de `endpoint.rs:405` ; aucune lecture d'`activation_at` d'un pin suivant.
- **P10** : chaîne sous la CA-PQ lue au profil (`K/key_negotiation.rs:590-599`) avec `now` à l'appel (446), empreinte comparée à l'unique feuille épinglée (`N/messages.rs:366-368`) ; instantané du profil pris à la connexion (`E/service/connection.rs:62-73`), jamais relu pendant la transaction. État « actif/suivant » : aucune lecture trouvée dans les fichiers lus (`crate::trust_update` non lu), D-42.
- **P16** : aucune lecture trouvée dans les fichiers lus (la confirmation n'utilise que `gateway_pq_public_key` capturée en 482). **P19** : idem, `commit.verify` avec la clé de la feuille **épinglée** capturée à la préparation (242-244), non celle de la feuille qui a signé la réponse.
- **P23** : `ProtectedIdentityStore::prepare_for_profile` (61-72) → `prepare_identity_for_connection` (`K/certificate_renewal/promotion.rs:126-158`) : promotion locale échue, refus `ActivationPending` (terminal, `B/negotiation.rs:51-58`) ; l'appel est dans `prepare_for_profile_via` (610), que le renouvellement dans le tunnel emprunte aussi (509-523). P23 est de type I (source d'implémentation seulement) et dit lui-même ne pas viser les renouvellements : observation sans clause (D-43, surplus).

## 9. Points d'annulation et leur mécanisme (YAML `await_points`, 67 points)

Total : 67 points ; par fenêtre : `pre-request` 18, `request-sent` 3, `posed-unconfirmed` 5, `confirm-sent` 5, `post-commit` 4 (dont `B/slot_renewal.rs:146,223` après désarmement de la garde), `renewal-armed` 5, `renewal-run` 1 (`B/controller.rs:831`, couvre la préparation avant la garde et `renew_slot`), `connect-run` 1 (`B/controller.rs:480`), `restore-task` 1 (`B/slot_renewal.rs:77`), `floor-task` 1 (`E/service/connection.rs:379`), `legacy-posed` 1 (`B/controller.rs:134`), `disconnect` 8 (dont `E/service/connection.rs:264`), `retry-sleep` 2, `poll` 12 ; 28 `.await` écartés avec une raison propre à chaque ligne (verrous, chemin classique, DNS, retour immédiat de `renew_now`). Le script refuse tout `.await` ni référencé ni écarté (95 lignes, 6 fichiers). Les textes de chaque point ont été réécrits ligne à ligne après REVIEW-B08.
**Mécanismes (par lecture)** : (a) la tâche de connexion est un `tokio::spawn` dont le `JoinHandle` est annulé par `abort_task` (`B/controller.rs:465-518,840-848`), appelé par `connect` et `disconnect` ; le futur est détruit à son `.await` interne courant ; (b) **aucune garde** dans le chemin initial : `NegotiatedKey` est lâchée (QUIC fermé, la gateway restaure) mais le PSK local reste posé ; (c) renouvellement : `RestorePrevious` armé avant `rekey_peer` (`B/slot_renewal.rs:124-129`) ; son `Drop` lance `rekey_peer(previous)` dans une **tâche détachée** (`Handle::try_current().spawn`, 67-91) que `abort_task` n'arrête pas et qui saute la restauration si l'époque a changé (70-76) ; l'`await` de la ligne 77 est celui de cette tâche, non un point du futur annulé ; (d) `backend.up` et `rekey_peer` du backend réel ne contiennent aucun `.await` (`B/wireguard.rs`, 0 ligne) : une annulation intervient avant ou après, jamais au milieu ; (e) fenêtres notables : `B/negotiation.rs:226-227` (commit vérifié, reçu non stocké, plancher non élevé : pas de `release` plus tard, accepté par §12.2:1843-1848), `B/slot_renewal.rs:146,223` (garde désarmée, reçu et profil de plan de données encore anciens : un `release` nommerait l'ancienne transaction, no-op), `K/key_negotiation.rs:610` (promotion d'identité par le magasin, atomicité non lue) ; (f) l'élévation du plancher (`E/service/connection.rs:378-379`) est une tâche détachée : sa destruction perd l'élévation, jamais le PSK ni le tunnel.

## 10. Écarts code ↔ contrat (constats de lecture, 2026-11-28, révision `fced071d`, corrigés après revue B08)

Nature : `écart` (le code fait autre chose que le texte), `absence` (exigé, non trouvé), `surplus`, `ambigu`. Aucun n'est accompagné d'un correctif ni d'un jugement de gravité. Ids : D-31 et suivants (D-01 à D-30 : partie gateway) ; un écart retiré garde son numéro (D-46).

- **D-31 ambigu** (incohérence rédactionnelle du contrat ; le code est conforme au §12.5) (Q-02) · §11.4:1660-1661 « deux secondes », amendé par §12.5:2156-2163 (« n'est pas celui de deux secondes que cette section nommait à l'origine ... onze secondes ») · `B/negotiation.rs:31,40,155-157` : 3 tentatives, 11 s entre deux, aucun sommeil après la dernière. Pas un écart du code : le §11.4:1660 est périmé. Confirmer : mesure du repos de 10 s côté gateway.
- **D-32 écart** · §12.1:1745, §13:2338, §7.4:1064-1065 · `A/client.rs:56-77`, `K/key_negotiation.rs:242-244`, `B/negotiation.rs:241,254` : fermeture avant la vérification du commit et avant `Up`. Si `verify` échoue ensuite : `Err`, pas de reçu ni d'événement `Protection` ni de `Up`, journal « La gateway a restauré son slot » alors qu'elle a signé, nouvelle tentative après 11 s. Sans effet sur le slot (§12.1:1749). Confirmer : exécution avec un commit invalide.
- **D-33 écart** · clause primaire §13:2325 ; inférence : §11.2:1601-1606 · `B/negotiation.rs:486-489`, `B/wireguard.rs:1061-1072` : pas de séquence d'observation ; âge murale comparé à une durée monotone (un recul d'horloge peut admettre un handshake antérieur) ; erreur de lecture ≡ `None`. Confirmer : `defguard_wireguard_rs`, WireGuard-NT, saut d'horloge (Q-01).
- **D-34 écart / ambigu** (portée réduite) · §13:2325, §12.3:1959-1976 · `B/negotiation.rs:187,450`, `B/wireguard.rs:868-872,889` : référence prise ligne 187, avant la construction du profil et `up` ; fenêtre jusqu'à `configure_interface` ; bornée par l'ordre gateway-pose puis réponse ; la condition ne porte pas le PSK. Confirmer : effet de `configure_interface` sur la session (non lu), liste « à observer sur cible » du §3.
- **D-35 écart** · §12.3:1901-1903 « Orion mesure depuis sa propre pose » · `B/controller.rs:313-331`, `B/renewal.rs:29`, `B/negotiation.rs:226-235` : horloge et base d'octets créées au retour du commit ; écart borné par l'attente du handshake (≤ 45 s) et l'aller-retour du commit ; l'échéance retenue est le max des deux horloges (`B/renewal.rs:65`), conforme sur ce point. Confirmer : mesure de l'écart pose → reçu.
- **D-36 absence** · §12.2:1828 (échéance : « PSK zéroïsé » côté Orion), §12.3:1929-1932 « jusqu'à 100 % » · `B/controller.rs:739-767`, `B/renewal.rs:55-93` : deux volets : zéroïsation à l'échéance (aucun porteur : le reçu et le PSK restent jusqu'à `down` ou remplacement) et arrêt des relances à 100 % (aucune borne ; plafond 15 min). La valeur signée `psk_lifetime_secs` est vérifiée dans `N/messages.rs:595-604`, qui est le seul porteur trouvé de la durée ; recherche `psk_lifetime|NEGOTIATED_PSK|zeroi` dans `orion-core` et `orion-engine` (hors tests) : `provisioning.rs:150` (hérité) et le calcul de 80 %. Confirmer : exécution après 24 h sans renouvellement abouti.
- **D-37 absence** · §12.3:1909-1914 · `E/service.rs:608-632`, `E/service/connection.rs:275-290`, `E/service/certificates.rs:89-181` : seuls appelants de `controller.connect` : `start_connection` et `renegotiate_on_stale_handshake` ; seul appelant de `renew_now` : `RenewPsk` ; aucun écouteur de changement de réseau ni d'incident opérateur ; la rotation de certificat client s'achève par un journal, sans renégociation de PSK ; `lock_watch.rs` ne traite que verrouillage et suspension. Trois déclencheurs sur quatre sans porteur ; « reconnexion utilisateur » a le sien. Confirmer : exécution d'un changement de réseau.
- **D-38 ambigu** (message inexact, pas une clause) · §11.5:1668-1691 · `B/negotiation.rs:257-273,285-289` : « La gateway a restauré son slot précédent » pour toute erreur de `commit_negotiated_slot` : vrai pour `up` et l'absence de handshake, faux pour un commit perdu ou invalide. Confirmer : exécution avec perte du commit.
- **D-39 écart** (requalifié après revue B08) · §11.5:1677, §11.5:1688-1691 (commit perdu : les deux PSK sont identiques, Orion garde « nouveau PSK, posé à l'étape 7 » et renégocie), §12.3:1988-1992 (pas de handshake : restauration conforme) · `B/slot_renewal.rs:59-98,140-141`, test `a_failed_confirmation_puts_the_previous_psk_back` (`B/tests.rs:964`, erreur « lost ») : `confirm().await?` en échec (commit perdu, invalide, rejeté) laisse la garde armée, qui réinscrit l'**ancien** PSK alors que la gateway a pu committer le nouveau : le tunnel tombe jusqu'au handshake vieilli (150 s). Le commentaire `B/slot_renewal.rs:36-41` suppose « la gateway restaure son slot », vrai en v4. Cas « pas de handshake » : conforme. Pendant de D-25. Confirmer : exécution d'un renouvellement avec perte du commit.
- **D-40 ambigu** (réduit) · §7.5:1128-1129, §12.2:1831-1833 · `B/controller.rs:559-577` : le code suit l'ordre du §7.5 (envoi, zéroïsation, démontage) ; le §12.2 peut se lire comme plaçant la zéroïsation après le démontage, sans l'écrire ; ambiguïté résiduelle du contrat seulement (formulation resserrée à l'intégration, contre-revue B08).
- **D-41 ambigu** · §12.2:1834-1841 · `B/controller.rs:428-445`, `E/service.rs:622-625` : `Connect` d'un autre profil n'appelle ni `stop_connection` ni `down()` ni `release` ; le reçu est jeté, l'adaptateur reconfiguré, le slot de l'ancien profil reste jusqu'au vieillissement (§12.4) ; contrat muet ; test `connecting_another_profile_drops_an_unrelated_receipt` (`B/tests.rs:333`).
- **D-42 écart** (probable ; effet NV) · §13:2300-2302 « état actif/suivant du profil » · `K/key_negotiation.rs:575-600`, `N/messages.rs:338-376`, `K/certificates.rs:680-708`, `K/certificate_renewal/trust_store.rs:268-284`, `K/trust_update.rs:270-325,363-409` : un état de confiance avec feuille gateway active et suivante existe mais n'est lu que par l'inventaire, la récupération et la mise à jour de confiance ; la négociation compare à la seule feuille du profil ; aucun écrivain de `settings.gateway_pq_certificate` trouvé hors import et brouillon. Confirmer : effet d'une rotation de feuille gateway (exécution).
- **D-43 surplus** (sans clause) · AUD-07 P23 (type I) · `K/key_negotiation.rs:61-72,509-523,610` : promotion d'identité aussi avant un renouvellement dans le tunnel ; l'implémentation de `prepare_for_profile` n'a aucun `.await` interne propre.
- **D-44 absence** · §3.3:480-484 (« l'admission, le chargement initial et le hot-reload refusent les doublons ») et tableau `NEGOCIATION-DE-CLE-V5.md:3136` · `P/admission.rs:153-217`, test `two_peers_receive_two_vips` (`P/admission.rs:478-483` : deux pairs de clés différentes, mêmes empreintes d'aide, admis), `crates/aether/src/config.rs:1004-1082`, `crates/helios-provisioning/src/certificates/staging.rs:574-599` : aucune comparaison d'empreinte dans `admit_with_key_negotiation` ; le registre (`assert_fingerprints_free`) n'est appelé que si un registre existe (`peers.rs:211-213`) et nomme un pair, non deux clés ; sans registre : non suivi au-delà de `crates/heliosd/src/commands/peer.rs:70-89`. Confirmer : admettre deux pairs de même empreinte sur une gateway sans domaine de confiance.
- **D-45 ambigu** (réduit ; sans conséquence lisible) · §15.2 (aucune clause) · `S/signing/enrollment.rs:178,196-247`, `crates/astra-operator/src/signing/mod.rs:215-232` : `assert_client_leaf(leaf, from, from)` ne couvre que l'instant de début, mais l'émetteur fixe lui-même `not_before/not_after = leaf_validity` et refuse l'intervalle vide (178) : contrôle de cohérence a posteriori affaibli, sans effet pratique par lecture.
- **D-46 retiré après revue B08** : l'import qui crée un profil Helios est le document signé v5, qui refuse tout `mode` ou `minimum_mode` autre que `ml_kem` (`K/profile_import/json.rs:258-264`) ; `ml_kem` est le plancher maximal : suppression puis réimport ne peut pas l'abaisser.
- **D-47 ambigu** · §4.5:745-760 · `A/client.rs:56-57`, `A/endpoint.rs:120` : 5 s littéral côté Orion ; `COMMIT_DELIVERY_TIMEOUT` n'est utilisée que par la gateway (`A/server.rs:628`) ; pas de ligne dans le tableau.
- **D-48 surplus** · §19:2783-2795 · `B/controller.rs:61-163,503-516`, `K/provisioning.rs:158-188`, `crates/helios-api/src/lib.rs:390` : un profil `classic` avec `heliosd_url` et sans PSK appelle `POST /api/provision` après `up`, puis `backend.up` avec un PSK « négocié » (134) ; chemin hérité hors protocole v5, vivant et testé (`B/tests.rs:567-640`) ; la gateway sert la route (voir R-06).
- **D-49 absence** (R-01) · §3.3:482-484 · `crates/aether/src/config.rs:1004-1082` : le chargement initial et le hot-reload ne refusent pas les doublons d'empreintes TLS/PQ (`validate_peer_identities` : VIP et clé publique seulement) ; aucun autre porteur dans `crates/` (recherche des deux champs).
- **D-50 écart** (R-02 ; NV pour l'effacement par `Drop`) · §9.2:1433-1434, §16:2630 · `K/key_negotiation.rs:458-471` : la clé ML-KEM privée est déplacée dans `secret_key` (459) et tenue jusqu'à la fin du bras (471), après `derive_negotiated_psk` (466) ; le contrat exige l'effacement avant la dérivation ; l'effacement lui-même (`Drop` du type de `crates/aether/src/pq.rs`) n'est pas lisible ici.
- **D-51 ambigu** (R-03, requalifié par le producteur) · §7.5:1083-1087 · `B/controller.rs:528-559`, `K/key_negotiation.rs:696-744` : aucun contrôle de fraîcheur du handshake avant le `release` ; sur tunnel mort la tentative attend les 2 s ; la phrase du contrat porte sur l'absence de repli vers le port public (non fait), pas sur l'obligation de s'abstenir : ambigu, non écart.
- **D-52 ambigu** (R-04 ; NV) · §12.2:1832-1833 · `K/key_negotiation.rs:681,717-722,756` : « bornée à deux secondes » : `RELEASE_TIMEOUT` ne couvre que la requête HTTP ; `identities.load` (717) n'a pas de borne lisible.
- **D-53 surplus** (R-05) · §12.3:1916-1918 · `B/controller.rs:622-628,655-667,700-733`, `B/wireguard.rs:1061-1072` : une erreur de lecture du backend vaut `None`, donc « handshake vieilli » : journal « aucun handshake depuis 150 s » et renégociation (budget de 3) sur une simple erreur de lecture.
- **R-06** (gateway ; **à reporter dans la partie gateway par le coordinateur**, non porté dans `AUD-08-gateway.md`) · surplus · §19:2787-2795 · `crates/helios-api/src/lib.rs:390`, `crates/helios-api/src/provision.rs:1-40` : la gateway sert toujours `POST /api/provision` (PSK installé hors v5).

## 11. Symétrie gateway / Orion

| Écart gateway | Pendant côté Orion |
| --- | --- |
| D-01, D-03, D-21, D-22 (preuve de handshake) | D-33, D-34 ; attente de 250 ms (pas de lecture unique) ; dry-run : âge entier, `up` et `rekey_peer` mettent 0 |
| D-05, D-08, D-04 (générations) | pas de génération ; propriété = `transaction_id` du reçu (`B/slot_renewal.rs:158-163`) et époque du plan de données (`B/controller.rs:851-873`, incrémentée avant l'abandon, 841) |
| D-06, D-24, D-25, D-26 (rollback, annulation) | chemin initial : aucun rollback local ; renouvellement : `RestorePrevious`, conforme sur « pas de handshake », écart sur commit perdu (D-39) ; pas de PSK précédent sauvegardé à la première négociation |
| D-10, D-11, D-29 (challenge, fermeture) | challenge reçu et validé (`A/client.rs:184-196`) ; erreurs : fermeture par `Drop` ; succès : `close(0)` explicite avant vérification (D-32) |
| D-12 (relecture de confiance) | instantané du profil, aucune relecture (§8) |
| D-14, D-15 (horloge de vie) | D-35 (départ au reçu) |
| D-27, D-30 (génération après écriture backend, repos 10 s) | pas de génération ; le repos n'est respecté que par le sommeil de la boucle (11 s) : `connect()` n'a aucune mémoire d'un rollback récent |
| D-16 à D-20, D-28 | gateway seule |
| plancher (§8 gateway) | élevé après le commit, de façon asynchrone, et non avant la signature ; aucun chemin d'abaissement trouvé pour un profil Helios (D-46 retiré) |

## 12. Invariants d'`AGENTS.md` (« Key negotiation », « Identity, trust and crypto ») : porteur côté Orion

| Invariant | Porteur (par lecture) |
| --- | --- |
| v5 servi ; `classic` non négociable | `ProfileKind` / `negotiates` (`K/config.rs:651`) ; deux modes seulement (`N/messages.rs:19`) ; D-48 |
| un QUIC = une transaction, fermé après commit | `PendingChallenge` consommé par `negotiate` (`A/client.rs:224-249`), fermeture `A/client.rs:76` |
| vivacité = handshake WireGuard | `B/mod.rs:59`, `B/controller.rs:622-675` |
| commit exige une preuve de handshake | `B/negotiation.rs:454-466` (réserves D-33, D-34) |
| rollback survit à l'annulation | renouvellement seulement (`B/slot_renewal.rs:59-98`) ; chemin initial : aucun côté Orion |
| `release` dans le tunnel | `K/key_negotiation.rs:696-842` ; aucun message `release` dans l'ALPN |
| ne jamais journaliser PSK ni clés | `Debug` masqué (`K/key_negotiation.rs:141-164`), `SecretString::Drop` ; non audité au-delà |
| aléa par `aether::random` | `K/key_negotiation.rs:661-671` |

## 13. Transitions sans test (aucun test exécuté)

Sans test dédié par lecture des noms : **T-O-02, T-O-04** (pose, confirmation et commit de bout en bout : aucun test de `K/key_negotiation/tests.rs` ni de `B/tests.rs` n'appelle `prepare`/`confirm` contre une gateway ; `only_a_fresh_wireguard_handshake_confirms_negotiation` ne teste que `wait_for_new_handshake`), **T-O-05** après `up` (seuls les échecs d'identité sont testés), **T-O-15** pour l'**ordre** `release` → zéroïsation → `down`, **T-O-20, T-O-23** (gestes de `S/signing/enrollment.rs`, tests de signature non lus). Couverture mince : T-O-16 (six tests de plancher, aucun d'échec de `save_profile`) ; T-O-12 et T-O-14 sont testés avec un faux `PendingRenewal`, sans gateway. Aucun test d'unicité d'empreinte à l'admission (D-44), ni du commit perdu en renouvellement (D-39).

## 14. Ce qui n'a pas été lu, limites

Lus après REVIEW-B08 pour trancher : corps de `B/tests.rs`, des tests de plancher du moteur, de 6 tests du registre d'invitations. Lus intégralement : `K/key_negotiation.rs`, `B/{mod,negotiation,controller,renewal,slot_renewal,wireguard}.rs`, `A/client.rs`, `E/service/connection.rs` (le dossier engine n'a pas été parcouru plus loin : `E/service/profiles.rs` lignes 60-155 et 600-660, `E/service.rs` 610-640 et 750-762, `E/serve.rs`, `E/lifecycle.rs` par recherche), `N/enrollment.rs`, `K/enrollment.rs`, `K/enrollment_draft.rs`, `P/admission.rs`, `S/enrollment.rs`, `S/signing/enrollment.rs`. Bornés (ancres seulement) : liste `files_partial` du YAML. **Non lus** : `N/enrollment/document.rs`, `N/{mod,messages,authentication,derivation}.rs` (définitions seulement, lots RUST-01/02), `K/trust_update`, `K/certificate_renewal` (sauf `promotion.rs:110-160`), `K/provisioning.rs`, `E/service/certificates.rs`, `E/lock_watch.rs`, `endpoint_resolution`, `net_pin` (définitions), `defguard_wireguard_rs`, noyau et WireGuard-NT, `P/session.rs` (en-tête) et `P/certificates.rs` (en-tête), `K/gateway_admin.rs:476` (appelant d'`admit_peer`), `crates/heliosd/src/commands/peer.rs`. Tests : relevés par nom ; corps lus seulement pour `B/tests.rs` 277-350, 870-1030, 1190-1314 ; tests de `aether` (`N/enrollment/tests.rs`, `N/tests.rs`) non relevés (lots RUST). Les `exercises` des tests dont le corps n'a pas été lu viennent du nom. Les `calls` des fonctions sans métadonnées explicites sont calculés par un balayage de noms uniques (heuristique). Les roles de ces fonctions sont la première phrase de leur commentaire. Aucune conformité du Rust n'est établie ; Q-01, Q-02, Q-07, Q-08 restent ouvertes.

## 15. Sortie du script (`python3 formal/specification/audit/aud-08/check_code_map.py code-map-orion.yaml`, depuis la racine ; puis sans argument pour la carte gateway)

```text
file read                                                                await lines referenced discarded
aether-key-negotiation/src/client.rs                                               9          9         0
orion-core/src/backend/controller.rs                                              35         15        20
orion-core/src/backend/negotiation.rs                                             15         14         1
orion-core/src/backend/slot_renewal.rs                                            11         10         1
orion-core/src/key_negotiation.rs                                                 13         13         0
orion-engine/src/service/connection.rs                                            12          6         6
(files read with no await line in non-test code: 9)
TOTAL                                                                             95         67        28
await points by window: {'confirm-sent': 5, 'pre-request': 18, 'request-sent': 3, 'legacy-posed': 1, 'connect-run': 1, 'disconnect': 8, 'poll': 12, 'renewal-run': 1, 'retry-sleep': 2, 'posed-unconfirmed': 5, 'post-commit': 4, 'restore-task': 1, 'renewal-armed': 5, 'floor-task': 1}
functions=251 states=4 transitions=24 await_points=67 discarded=28 tests=158 anchors_checked=540
ERRORS: 0
```

```text
file read                                                                await lines referenced discarded
aether-key-negotiation/src/client.rs                                               9          0         9
aether-key-negotiation/src/framing.rs                                              4          4         0
aether-key-negotiation/src/server.rs                                              29         15        14
aether-key-negotiation/src/transaction.rs                                          2          2         0
heliosd/src/key_negotiation/protocol.rs                                           31         23         8
heliosd/src/key_negotiation/server.rs                                              8          5         3
heliosd/src/key_negotiation/transaction.rs                                        27         24         3
(files read with no await line in non-test code: 9)
TOTAL                                                                            110         73        37
await points by window: {'reserving': 4, 'reserved': 44, 'post-rollback': 3, 'post-commit': 3, 'other-slot-writer': 15, 'armed-unreserved': 4}
functions=128 states=5 transitions=27 await_points=73 discarded=37 tests=143 anchors_checked=644
ERRORS: 0
```

## 16. Corrections après revue B08 (`REVIEW-B08.md`, « accepté sous corrections »)

Chaque constat a été rouvert au code et au contrat avant correction. Constat → action :

| Constat | Vérification (lecture) | Action |
| --- | --- | --- |
| B-1 D-39 | §11.5:1677,1688-1691 ; `B/slot_renewal.rs:59-98,140-141` ; test `B/tests.rs:964` ; §12.3:1988-1992 : confirmé | D-39 requalifié en écart pour `confirm` en échec ; cas « pas de handshake » dit conforme |
| B-2 D-46 | `K/profile_import/json.rs:258-264` : l'import impose `ml_kem` ; confirmé | D-46 retiré (numéro conservé) ; §6 et §11 corrigés ; `floor.can_lower` réécrit |
| B-3 étape 12 | `B/negotiation.rs:241` puis `254` ; `E/service/connection.rs:378` : confirmé | `client_sequence[12].difference` réécrit : `Protection` avant `Up`, élévation détachée non ordonnée |
| B-4 | `B/slot_renewal.rs:141-147,223` : confirmé | AP ajouté (fenêtre `post-commit`), retiré de `discarded_awaits` |
| B-5 | `B/slot_renewal.rs:59-98` (tâche détachée) ; `E/service/connection.rs:378-379` : confirmé | fenêtres `restore-task` et `floor-task` avec textes propres |
| C-6, C-8 | `B/controller.rs:831,134,480`, `E/service/connection.rs:264` : confirmés | `renewal-run`, `connect-run`, `legacy-posed`, `disconnect` ; tous les 95 textes réécrits ligne à ligne (état, ce qui est posé, mécanisme propres) |
| C-1 | D-31, D-33, D-34, D-40, D-42, D-43, D-44, D-45, D-48 relus | natures, clauses et portées corrigées en §10 |
| C-2 | R-01 à R-05 vérifiés au code et au contrat | D-49 (R-01), D-50 (R-02), D-51 (R-03, requalifié ambigu), D-52 (R-04), D-53 (R-05) ; R-06 consigné (gateway) |
| C-3, C-4, C-5 | §3.4, §4, §8 relus | réécrits |
| C-7 | corps lus | 60 rôles vides remplis ; `calls`, `state_read`, `state_written`, `locks` complétés pour les fonctions d'état (reçu, PSK, plancher, registre, enrôlement, admission, API) ; `peer_admit`, `prepare_identity_for_connection`, `registry_purge_lapsed`, `installed_new`, `mounted_profile` corrigés |
| Tests | corps lus (`B/tests.rs` en entier par balayage des appels et lecture ciblée, tests de plancher, 6 tests du registre d'invitations, 2 d'enrôlement) | `exercises` corrigés (`a_pending_request_is_exported_again_without_its_secrets` → `request_file` ; `incomplete_profile_rejected_before_the_network` → `profile_validate` ; autres) ; champ `exercises_basis` : `body` ou `name` (non vérifié) |
| Script | chemin respecté tel quel ; erreur si le nom n'est pas `code-map-*.yaml` ; avertissement si le rapport est introuvable | `check_code_map.py` ; les deux cartes à zéro erreur (§15) |

**Constats contestés (en partie).** D-40 : le relecteur le dit conforme au §7.5 et le §12.2 compatible ; accepté pour l'ordre du code, mais le §12.2:1831-1833 écrit « release avant le démontage, puis la zéroïsation locale », donc la zéroïsation après le démontage ; je garde `ambigu` réduit. R-03 : le relecteur propose `écart` ; le §7.5:1083-1087 interdit le repli vers le port public mais n'oblige pas à s'abstenir d'envoyer : `ambigu` (D-51). Tous les autres constats sont acceptés. Les `exercises_basis: name` (97 tests) restent non vérifiés.

**Liste finale des écarts** : D-31 ambigu (rédactionnel) ; D-32 écart ; D-33 écart ; D-34 écart/ambigu ; D-35 écart ; D-36 absence ; D-37 absence ; D-38 ambigu ; D-39 écart ; D-40 ambigu ; D-41 ambigu ; D-42 écart ; D-43 surplus ; D-44 absence ; D-45 ambigu ; D-46 retiré ; D-47 ambigu ; D-48 surplus ; D-49 absence ; D-50 écart ; D-51 ambigu ; D-52 ambigu ; D-53 surplus ; R-06 (gateway) surplus.
