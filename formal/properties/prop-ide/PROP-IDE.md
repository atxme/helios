---
task: PROP-IDE
batch: B15
repo_sha: f9555c87b8919d4e8501dc6d81796dda72ae5380
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: a73f01eb491ff58d6fb36f3b7211c1059c224515}
  - {path: docs/specification/ROTATION-CERTIFICATS.md, git_blob_or_sha256: 9a74d34bab2c61f797b82ac2189ea3d9746d9f6e}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/specification/MODEL-SEMANTICS.md, git_blob_or_sha256: 48687c4d602eba04f0573ab38ab853d1ce89b1a0}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/audit/aud-gate/gate.yaml, git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d}
  - {path: formal/specification/audit/aud-05/ambiguities.yaml, git_blob_or_sha256: e13269000774f3537ba8c8baaba67d973a25991d}
  - {path: formal/properties/prop-schema/schema.yaml, git_blob_or_sha256: 79e8031e9fbb38b41fa738730a757b6f1c32cbe4}
  - {path: formal/properties/prop-schema/mutation-lot.yaml, git_blob_or_sha256: 9d2c0f05d27aa80b170c9ce5f8339b318983128e}
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: 8ea742f24081963318f667a6fa828315ee53bdee}
  - {path: formal/governance/CORRECTIONS.md, git_blob_or_sha256: da4add76381e04372d5f948eee1ec88853f4ac21}
  - {path: formal/specification/reference/spec-adversary/adversary.yaml, git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: c3e388a4a510fb92c4484f82e0c5dc6c282ec27e}
  - {path: formal/properties/prop-fra/check_props.py, git_blob_or_sha256: 11b448d37f930d5f84d45446239e77eb2918efc9}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3"
command: python3 -B -I formal/properties/prop-ide/check_ide.py
bounds: n/a (énoncés de propriétés ; aucun outil de preuve, aucun build, aucun test Rust)
verdict: ouverte
limits: >-
  Aucun modèle de protocole exécuté. Les énoncés d'événements sont évalués sur des traces finies ; ni leur sens ni l'effet réel des mutations ne sont établis.
  Contrat lu par sections (§3, §4, §5.3, §7, §8, §10.2, §11, §13, §17, §19 et la rotation) et non en entier.
  Rust lu seulement aux ancres citées.
reviewer: à désigner
artifacts: []
---

# PROP-IDE : identité, format et authentification (B15)

Décomposition de `IDE-01` à `IDE-04`, `FIL-01` à `FIL-03` et `AUT-01` à `AUT-03`. Le registre qui fait foi est
[`prop-ide.yaml`](prop-ide.yaml) ; les blocs ci-dessous en sont engendrés par `check_ide.py --write`, qui les compare à chaque
contrôle. Ce lot énonce : il n'établit rien. Les tâches Tamarin, TLA+, automates temporisés et Rust prouveront exactement ces énoncés.

Lecture des énoncés : `Evenement(args)@i` est un événement d'`events.yaml` à l'instant `i` ; les arguments après `;` sont ajoutés au
fait de modèle (révision R-01) ; `_` est un argument anonyme. Les conventions ci-dessous sont celles de PROP-FRA (`honnete`, étages de refus) plus les
prédicats de PROP-IDE. Les règles X-17 à X-25 s'appliquent à toute propriété sur des événements ; les propriétés de fonction en sont exemptées, liste et
raison comprises.

<!-- BEGIN:conventions -->
- `honnete(p)` : le poste d'Orion du pair p exécute le protocole sans corruption : ni son hôte ni sa clé ML-DSA ne sont à l'adversaire. Les événements d'Orion de la liste ci-dessous ne sont émis que pour un pair honnête. Ce qu'un pair corrompu, ou un adversaire qui détient la clé ML-DSA de p, signe n'émet aucun événement d'Orion : cela n'apparaît que comme AdversaryMessageInjected ou comme message reçu par la gateway (RequestReceived, ConfirmationReceived). Un énoncé qui exige un événement d'Orion est restreint à honnete(p), ou a un événement d'Orion dans son antécédent.
- Profils exclus (p n'est pas honnête) : ADV-PEER, ADV-C-MLDSA, ADV-C-TLS-MLDSA, ADV-IMP-04.
- Profils conservés (p reste honnête) : ADV-NET, ADV-NET-L, ADV-FAULT, ADV-TRUST, ADV-C-TLS, ADV-C-WG, ADV-G-TLS, ADV-G-MLDSA, ADV-GW-ALT, ADV-HNDL, ADV-KEM-SS, ADV-PSK-NEG, ADV-PSK-STATIC, ADV-REQ, ADV-ENR.
- Événements d'Orion : AttemptBudgetExhausted, AttemptBudgetRestored, CandidateDerivedAtOrion, ChallengeRequested, ChallengeVerifiedByOrion, ChannelAuthenticatedAtOrion, CommitReceivedByOrion, CommitVerifiedByOrion, ConfirmationSent, EnrollmentDocumentImported, EnrollmentRequestCreated, HandshakeReadByOrion, NegotiationAttemptFailed, OperatorAnchorPinned, OrionDeclaredUp, OrionDisconnectRequested, OrionFloorElevationDispatched, OrionGenerationSwitched, OrionHandshakeProofEvaluated, OrionInstallCallIssued, OrionInstallReturned, OrionNegotiationEnded, OrionNegotiationStarted, OrionPoseReferenceTaken, OrionPskExpired, OrionReceiptStored, OrionReleaseOutcomeUnknown, OrionRestoreFailed, OrionRollbackTriggered, OrionSecretZeroized, OrionTrustStateRead, OrionTrustStateUpdated, ReleaseRequestedByOrion, RenegotiationTriggered, RequestSent, ResponseVerifiedByOrion, RetryScheduled, StaleHandshakeDetectedByOrion.
- Variable libre déclarée : m. Fonctions de modèle : alpn, at, att, attempt_of, cert_of, cfp, chal, commit, commit_validity, conf, cto_signed, cwg, early_bytes, enrol_pin, expected_life, gcert_of, gen_of_fp, gleaf, gnonce, gw, gwg, ident, issuer, kct, keymat, leaf_of, life, n_active, n_next, own_tlsfp, owner, p1_of, pqfp_gen, pqfp_of, pqkey, pqkey_of_leaf, prof, profile_of, san, selmode, sigctx, srvname, subject, tickets_sent, tlsfp_gen, tlsver, verifier_key, wgkey, τ.
- Constantes littérales admises : accepted, alpn_v5, ca_pq, commit_wait, connect, dom_commit, dom_confirmation, false, gateway, gateway_proc, issuer, k_commit, k_confirmation, kem_ct, kem_pk, ml_kem, mldsa_key, none, orion, psk_commitment, pt_commit, pt_conn, pt_reload_entry, pt_reload_failed, pt_request, quic, ranks_1_12, refused, repair, request, retry, static_psk, tls13, tls_key, unknown, wall.
- Prédicats de modèle (vrais seulement pour les tuples donnés par la trace) : admits_pq, admits_tls, admitted_fp, cert_checks_ok, client_leaf_switch, client_trusted, dup_fps, forged_with, has, has_trust_state, initial_gen, leaf_authorised, leaf_retired, malformed, newer, pair_authorised, pq_target, presents, readable, removed, resumed, retired, revoked, tls_chain_ok, tls_root.
- Propriétés de fonction exemptées des règles X-19 à X-25 : AUT-01-P20 (couverture des champs par la fonction d'encodage, sans événement) ; AUT-01-P21 (couverture des champs par la fonction d'encodage, sans événement) ; FIL-01-P01 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P02 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P03 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P04 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P05 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P06 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P07 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P08 (propriété de la fonction de décodage, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P10 (propriété d'une fonction de vérification ou d'encapsulation, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P11 (propriété d'une fonction de vérification ou d'encapsulation, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-01-P12 (propriété d'une fonction de décapsulation, sans événement : elle relève de RUST-01 et RUST-05) ; FIL-02-P01 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P02 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P03 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P04 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P05 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P06 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P07 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P08 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P09 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P10 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; FIL-02-P11 (propriété de la fonction d'encodage canonique, sans événement : aucun lemme symbolique) ; IDE-04-P01 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P02 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P03 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P04 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P05 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P06 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P07 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P08 (propriété de la fonction de vérification du certificat, sans événement) ; IDE-04-P09 (propriété de la fonction de vérification du certificat, sans événement).

| Étage de refus | Source | Citation du contrat |
| --- | --- | --- |
| challenge | §13 étape 4 rang 1 ; §5.3 (challenge absent, expiré ou déjà consommé : un challenge expiré est refusé à ce rang, étage challenge) | challenge présent dans l'état de la connexion, non expiré, non consommé, égal |
| forms | §13 étape 4 rang 2 | version, représentations canoniques, formes, dont les longueurs, matériaux de |
| wireguard_key | §13 étape 4 rang 3 | client_wg_public_key égale à celle du pair déjà lié par l'empreinte TLS |
| target | §13 étape 4 rang 4 | égaux à l'identité effectivement servie |
| floor | §13 étape 4 rang 5 | vérification du plancher du pair |
| freshness | §13 étape 4 rang 6 | fraîcheur de l'horodatage avec abs_diff ou calcul vérifié, avant toute |
| fingerprint | §13 étape 4 rang 7 | empreinte du certificat PQ admise pour le pair |
| certificate | §13 étape 4 rang 8 | certificat PQ client signé par CA-PQ |
| signature | §13 étape 4 rang 9 | signature ML-DSA-87 de la requête |
| cache | §13 étape 4 rang 10 | identifiant absent du cache de défense en profondeur |
| concurrency | §13 étape 4 rang 11 | absence de transaction concurrente et de période de repos pour ce pair |
| renewal | §13 étape 4 rang 12 | par le tunnel, seul un slot ml_kem committé est renouvelable, par une |
| reservation | §13 étape 4 rang 13 | réservation de la génération, sous le sérialiseur du pair |
| kem_input | §13 étape 4 rang 14 | en ml_kem, contrôle d'entrée FIPS 203 de la clé d'encapsulation |
| static_commitment | §13 étape 4 rang 15 | en static_psk, PSK configuré présent et engagement égal, comparé en temps |
| protocol | §5.3 ; §6.1 règle 3 (hors étape 4) | trame, encodage ou version invalides |
| peer | §5.3 (hors étape 4) | Une empreinte inconnue est refusée avant émission d'un challenge |
| confirmation | §11.3 (hors étape 4) : tout refus pendant l'attente de la confirmation, dont une trame qui n'est pas la confirmation attendue, une transaction ou un challenge invalide et une signature de confirmation qui échoue | la lecture de la confirmation échoue ou la connexion se ferme |
| internal | §5.3 (hors étape 4) | échec après authentification |
<!-- END:conventions -->

### Prédicats et fonctions abstraites

Une entrée par nom appliqué dans un énoncé (contrôle Y-12).

<!-- BEGIN:definitions -->
| Nom | Arité | Sens | Lu dans | Générations | Rapports |
| --- | --- | --- | --- | --- | --- |
| admits_pq | 3 | admits_pq(sn,p,q) : l'instantané sn attribue l'empreinte PQ q au pair p. | GatewayTrustStateRead | active, suivante et en attente | Même portée qu'admits_tls. |
| admits_tls | 3 | admits_tls(sn,p,f) : l'instantané sn attribue l'empreinte TLS f au pair p. | GatewayTrustStateRead | active, suivante et en attente | Contient toute paire client_trusted, et aussi les générations en attente, révoquées ou non : ni la révocation ni le retrait n'en retirent une entrée. |
| admitted_fp | 1 | admitted_fp(q) : l'empreinte PQ q est admise pour un pair. | PeerAdmitted | active, suivante et en attente | aucune |
| admitted_pq | 2 | admitted_pq(ctx,q) : l'empreinte PQ q est admise pour le pair du contexte de vérification ctx. | contexte de vérification | active, suivante et en attente | aucune |
| allowed_keys | 2 | allowed_keys(k,m) : ensemble des noms de champs permis pour un message de type k en mode m. | aucune (fonction du terme) | sans objet | aucune |
| alpn | 1 | alpn(s) : protocole applicatif négocié sur s. | poignée de main de la connexion s | sans objet | aucune |
| at | 1 | at(v) : instant du handshake que rapporte la valeur v du backend ; 0 pour « jamais » et pour une référence inconnue (IDE et AUT-03-P05 refusent alors la preuve) ; comparé à l'instant de HandshakeCompleted. | HandshakeReadByOrion, OrionPoseReferenceTaken | sans objet | aucune |
| att | 1 | att(s) : identifiant de la tentative d'Orion pendant laquelle la connexion s est ouverte. Une tentative est une exécution de la préparation d'une clé pour un profil ; elle commence par OrionNegotiationStarted(pr,r,n;a), qui porte son identifiant a. Plusieurs connexions peuvent avoir la même tentative (course d'adresses, seconde cible après `rejected`, §13 étape 7) ; une connexion n'en a qu'une et att(s) ne change pas. a n'est pas attempt_no (n), qui recommence à chaque séquence. | OrionNegotiationStarted, qui porte l'identifiant ; att(s) est fixé quand Orion ouvre s dans cette tentative, au plus tard à ChannelAuthenticatedAtOrion | sans objet | Unicité de l'identifiant : énoncée par IDE-03-P16, non supposée. Le profil de la tentative att(s) est prof(s). Distinct de attempt_of(t), numéro de la tentative dans sa séquence. Aucun événement d'events.yaml ne relie une connexion à sa tentative : ce lien revient au modèle (limite, transmis à SPEC-EVENTS). |
| attempt_of | 1 | attempt_of(t) : numéro de tentative de t. | OrionNegotiationStarted | sans objet | aucune |
| ca_pq_in_force | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| canonical_name | 1 | canonical_name(x) : le nom x est sous sa forme canonique. | aucune (fonction du terme) | sans objet | aucune |
| canonical_repr | 1 | canonical_repr(w) : chaque valeur de w est écrite sous sa seule représentation canonique (pas de doublon de clé ni d'encodage alternatif). | aucune (fonction du terme) | sans objet | aucune |
| cert_accepted | 4 | cert_accepted(cert,rl,ctx,now) : la fonction de vérification accepte le certificat. | aucune (fonction du terme) | sans objet | aucune |
| cert_checks_ok | 5 | cert_checks_ok(cert,w,sn,wg,q) : réussite, à l'heure w et sur l'instantané sn, de cette liste : (1) version 2 ; (2) rôle client ; (3) numéro de série de 16 octets non nul ; (4) signature par une CA-PQ en vigueur dans sn ; (5) clé WireGuard du certificat égale à wg, empreinte du certificat égale à q et q admise pour wg dans sn ; (6) durée d'au plus 825 jours ; (7) not_before ≤ w ≤ not_after ; (8) longueurs des clés ML-DSA et WireGuard ; (9) empreinte recalculée. La révocation et le retrait n'en font PAS partie (IDE-03-P06, P07). | ClockRead, GatewayTrustStateRead | celle du certificat présenté | Les contrôles 1 à 9 sont ceux d'IDE-04-P01 à P09. |
| cert_of | 1 | cert_of(req) : certificat PQ client joint à la requête. | terme de la requête | sans objet | aucune |
| cfp | 1 | cfp(req) : empreinte PQ du client déclarée dans la requête. | terme de la requête ou de la réponse (RequestSent, RequestReceived, ResponseSigned) | sans objet | aucune |
| chal | 1 | chal(x) : challenge porté par x. | terme de la requête ou de la réponse (RequestSent, RequestReceived, ResponseSigned) | sans objet | aucune |
| client_leaf_switch | 2 | client_leaf_switch(pr,gn) : l'événement OrionGenerationSwitched(pr,gn,act) bascule la feuille cliente, et non la feuille de la gateway. | OrionGenerationSwitched | génération cliente suivante | aucune |
| client_trusted | 4 | client_trusted(sn,p,f,q) : sn autorise la paire (f,q) pour le pair p à ce point de contrôle, si et seulement si : admits_tls(sn,p,f) ; admits_pq(sn,p,q) ; f et q sont de la même génération de p ; cette génération est active, ou suivante avec activation_at atteint à l'instant de la lecture ; ¬retired(sn,p,f,q) ; ¬revoked(f,sn) ; ¬revoked(q,sn). | GatewayTrustStateRead | active et suivante (admission activée) ; jamais en attente | Équivalence énoncée dans le sens ; une génération N+1 non activée est admise (admits_tls, admits_pq) sans être client_trusted. La chaîne et la fenêtre TLS relèvent de tls_chain_ok. |
| commit | 2 | commit(t,c) : message de commit de la transaction t. | aucune (fonction du terme) | sans objet | aucune |
| commit_validity | 1 | commit_validity(s) : identifiant de la valeur d'horloge de validité relue au commit sur s. | ClockRead | sans objet | aucune |
| conf | 2 | conf(t,c) : message de confirmation de la transaction t. | aucune (fonction du terme) | sans objet | aucune |
| crypto_shape_ok | 1 | crypto_shape_ok(w) : les clés, chiffrés et signatures de w ont la longueur et la forme de représentation attendues. | aucune (fonction du terme) | sans objet | aucune |
| cto_signed | 1 | cto_signed(resp) : délai de confirmation signé. | terme signé de la réponse | sans objet | aucune |
| cwg | 1 | cwg(x) : clé WireGuard cliente portée par x. | terme de la requête ou de la réponse (RequestSent, RequestReceived, ResponseSigned) | sans objet | aucune |
| decaps_input_ok | 1 | decaps_input_ok(w) : la clé de décapsulation et le chiffré de w ont été validés selon FIPS 203. | aucune (fonction du terme) | sans objet | aucune |
| decapsulated | 1 | decapsulated(w) : le chiffré de w est employé par ML-KEM.Decaps. | aucune (fonction du terme) | sans objet | aucune |
| decoded | 1 | decoded(w) : le décodeur accepte les octets w et en rend un message. | aucune (fonction du terme) | sans objet | aucune |
| decoded_len_ok | 1 | decoded_len_ok(w) : chaque champ encodé de w a, une fois décodé, la longueur exacte ou bornée que le §7 lui fixe. | aucune (fonction du terme) | sans objet | aucune |
| dom | 1 | dom(k) : étiquette de domaine du type k. | aucune (fonction du terme) | sans objet | aucune |
| dup_fps | 1 | dup_fps(r) : le motif r du rechargement refusé est un doublon d'empreinte. | NetworkConfigReloadFailed | active, suivante et en attente | aucune |
| early_bytes | 1 | early_bytes(s) : octets 0-RTT acceptés sur s. | poignée de main de la connexion s | sans objet | aucune |
| encapsulated | 1 | encapsulated(w) : la clé dencapsulation de w est employée par ML-KEM.Encaps. | aucune (fonction du terme) | sans objet | aucune |
| enrol_pin | 1 | enrol_pin(pr) : feuille épinglée à l'enrôlement. | donnée du profil, fixée à l'enrôlement | initiale | aucune |
| expected_life | 1 | expected_life(mode) : durée de vie attendue du mode. | aucune (fonction du terme) | sans objet | aucune |
| expected_name | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| expected_wg | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| field | 2 | field(x,f) : valeur du champ f. | aucune (fonction du terme) | sans objet | aucune |
| field_of | 2 | field_of(k,f) : f est un champ signé du type k. | aucune (fonction du terme) | sans objet | aucune |
| fips204_pk_ok | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| forged_with | 2 | forged_with(cert,g) : le certificat est signé avec la clé de CA-PQ divulguée de génération g. | SecretDisclosed | génération de la CA divulguée | aucune |
| fpr | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| gcert_of | 1 | gcert_of(resp) : certificat PQ de la gateway. | terme signé de la réponse | sans objet | aucune |
| gen_of_fp | 1 | gen_of_fp(x) : génération à laquelle appartient l'empreinte x. | donnée d'enrôlement | active, suivante et en attente | aucune |
| gleaf | 1 | gleaf(resp) : feuille PQ de la gateway. | terme signé de la réponse | sans objet | aucune |
| gnonce | 1 | gnonce(resp) : gateway_nonce. | terme signé de la réponse | sans objet | aucune |
| gw | 1 | gw(pr) : gateway du profil pr. | donnée du profil, fixée à l'enrôlement | initiale | aucune |
| gwg | 1 | gwg(x) : clé WireGuard de la gateway. | terme signé de la réponse | sans objet | aucune |
| has | 2 | has(x,champ) : le message x porte le champ nommé. | aucune (fonction du terme) | sans objet | aucune |
| has_mode | 1 | has_mode(w) : w porte un champ de mode. | aucune (fonction du terme) | sans objet | aucune |
| has_name | 1 | has_name(w) : w porte un champ de nom de serveur. | aucune (fonction du terme) | sans objet | aucune |
| has_trust_state | 1 | has_trust_state(pr) : le profil pr porte un bloc d'état de confiance. | donnée du profil, fixée à l'enrôlement | sans objet | aucune |
| honnete | 1 | honnete(p) : voir conventions.honnete (définition de PROP-FRA). | conventions.honnete | sans objet | aucune |
| ident | 1 | ident(g) : identité annoncée de la gateway g, comparée à la cible. | aucune (fonction du terme) | sans objet | aucune |
| initial_gen | 2 | initial_gen(p,gn) : gn est la génération du pair p à sa première admission. | PeerAdmitted | initiale (active) | Dispensée de ClientGenerationAdmissionActivated (IDE-03-P04). |
| issuer | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| kct | 1 | kct(resp) : chiffré ML-KEM. | terme signé de la réponse | sans objet | aucune |
| kem_input_ok | 1 | kem_input_ok(w) : la clé dencapsulation de w a passé les contrôles dentrée de FIPS 203, dont le contrôle du module. | aucune (fonction du terme) | sans objet | aucune |
| keymat | 1 | keymat(req) : matériau de clé du client dans la requête. | terme de la requête | sans objet | aucune |
| keys | 1 | keys(w) : ensemble des noms de champs présents dans w. | aucune (fonction du terme) | sans objet | aucune |
| kind | 1 | kind(w) : type de message annoncé par w. | aucune (fonction du terme) | sans objet | aucune |
| leaf_authorised | 2 | leaf_authorised(sn,q) : sn autorise la feuille PQ q de la gateway. | OrionTrustStateRead | active et suivante | Ne contient pas l'appariement TLS (pair_authorised) ni le retrait (leaf_retired). |
| leaf_of | 1 | leaf_of(f) : gateway qui détient la clé de la feuille f. | feuille TLS présentée | sans objet | aucune |
| leaf_retired | 2 | leaf_retired(sn,q) : la feuille PQ q est retirée dans sn. | OrionTrustStateRead | toute génération retirée | Indépendant de leaf_authorised : les deux sont énoncés (IDE-03-P10, P14). |
| len | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| life | 1 | life(resp) : durée de vie signée. | terme signé de la réponse | sans objet | aucune |
| malformed | 1 | malformed(req) : la requête ne respecte pas les formes (§13 étape 4 rang 2). | aucune (fonction du terme) | sans objet | aucune |
| mldsa_inputs_ok | 1 | mldsa_inputs_ok(w) : la clé et la signature ML-DSA-87 de w ont passé les contrôles dentrée de FIPS 204. | aucune (fonction du terme) | sans objet | aucune |
| mldsa_pk | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| mldsa_verified | 1 | mldsa_verified(w) : la signature ML-DSA-87 de w est soumise à la vérification. | aucune (fonction du terme) | sans objet | aucune |
| mode_of | 1 | mode_of(w) : mode de négociation annoncé par w. | aucune (fonction du terme) | sans objet | aucune |
| n_active | 1 | n_active(ls) : nombre de générations actives de l'état ls. | OrionTrustStateUpdated | active, suivante | aucune |
| n_next | 1 | n_next(ls) : nombre de générations suivantes de l'état ls. | OrionTrustStateUpdated | active, suivante | aucune |
| name | 1 | name(w) : nom de serveur porté par w. | aucune (fonction du terme) | sans objet | aucune |
| newer | 3 | newer(hv,rv,k) : la valeur lue hv est strictement plus récente que la référence rv de nature k (toute lecture non nulle pour k = never). | HandshakeReadByOrion, OrionPoseReferenceTaken | sans objet | aucune |
| nonzero_ids | 1 | nonzero_ids(w) : aucun identifiant de w (transaction, challenge, nonce) n'est entièrement nul. | aucune (fonction du terme) | sans objet | aucune |
| not_after | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| not_before | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| own_tlsfp | 1 | own_tlsfp(s) : empreinte de la feuille TLS qu'Orion présente sur s. | poignée de main de la connexion s | active ou suivante | aucune |
| owner | 1 | owner(f) : pair à qui la clé de l'empreinte f a été délivrée. | donnée d'enrôlement | active, suivante et en attente | aucune |
| p1_of | 1 | p1_of(pr) : pair que désigne le profil pr. | donnée du profil ou du certificat | sans objet | aucune |
| pair_authorised | 3 | pair_authorised(sn,f,q) : sn autorise ensemble la feuille TLS f et la feuille PQ q ; la feuille TLS suivante n'est autorisée qu'à partir de activation_at, à l'instant de la lecture (§3.3). | OrionTrustStateRead | paire active, ou paire suivante à partir de activation_at, sans croisement | aucune |
| pq_target | 3 | pq_target(sn,f,q) : q est une feuille PQ appariée à la feuille TLS f dans sn, donc une de celles qu'Orion peut viser quand la connexion a présenté f ; deux paires peuvent partager f (rotation de la seule feuille PQ). | OrionTrustStateRead | celles de pair_authorised | pq_target(sn,f,q) implique pair_authorised(sn,f,q). |
| pqfp_gen | 2 | pqfp_gen(p,gn) : empreinte PQ de la génération gn du pair p. | ClientGenerationCommitted (l'événement ne porte aucune empreinte) | la génération gn nommée, suivante comprise | aucune |
| pqfp_of | 1 | pqfp_of(tgt) : feuille PQ de gateway que désigne la cible tgt. | RequestSent | sans objet | aucune |
| pqkey | 1 | pqkey(cert) : clé publique ML-DSA du certificat. | aucune (fonction du terme) | sans objet | aucune |
| pqkey_of_leaf | 1 | pqkey_of_leaf(q) : clé publique ML-DSA de la feuille q. | aucune (fonction du terme) | sans objet | aucune |
| prefix | 2 | prefix(a,b) : a est un préfixe de b. | aucune (fonction du terme) | sans objet | aucune |
| presents | 2 | presents(pr,f) : le profil pr détient la clé privée TLS de la feuille f et la présente. | donnée du profil | active et suivante | aucune |
| prof | 1 | prof(s) : profil employé sur la connexion s d'Orion. | ChannelAuthenticatedAtOrion | sans objet | prof(s) est le profil de la tentative att(s). |
| profile_of | 1 | profile_of(t) : profil de la transaction t. | OrionNegotiationStarted | sans objet | aucune |
| readable | 1 | readable(sn) : l'état de confiance lu est présent, lisible et de signature valide. | OrionTrustStateRead | sans objet | aucune |
| removed | 2 | removed(p,rm) : le pair p figure dans la liste peers_removed rm. | NetworkConfigReloaded | sans objet | aucune |
| resumed | 1 | resumed(s) : la session TLS de la connexion s est reprise d'un ticket. | poignée de main de la connexion s | sans objet | aucune |
| retired | 4 | retired(sn,p,f,q) : la génération de la paire (f,q) du pair p est retirée dans sn. | GatewayTrustStateRead | toute génération antérieure retirée | Exclut client_trusted. Indépendant de la révocation. |
| revoked | 2 | revoked(x,sn) : l'empreinte x est révoquée dans sn (état gateway ou état du profil Orion). | GatewayTrustStateRead, OrionTrustStateRead | toute génération | Exclut client_trusted. N'enlève rien à admits_tls ni admits_pq. |
| role | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| san | 1 | san(f) : nom porté par la feuille f. | feuille TLS présentée | sans objet | aucune |
| selmode | 1 | selmode(resp) : mode signé. | terme signé de la réponse | sans objet | aucune |
| serial | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| set_field | 3 | set_field(x,f,v) : x avec le champ f remplacé par v. | aucune (fonction du terme) | sans objet | aucune |
| sha256 | 1 | sha256(x) : condensé SHA-256 de x. | aucune (fonction du terme) | sans objet | aucune |
| sig | 1 | sig(cert) : signature portée par le certificat. | aucune (fonction du terme) | sans objet | aucune |
| sig_ok | 2 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| sigbytes | 2 | sigbytes(k,x) : octets signés. | aucune (fonction du terme) | sans objet | aucune |
| sigctx | 2 | sigctx(k,x) : contexte de signature de l'objet x de type k. | aucune (fonction du terme) | sans objet | aucune |
| signed_bytes | 1 | signed_bytes(cert) : octets signés du certificat. | aucune (fonction du terme) | sans objet | aucune |
| signed_kind | 1 | signed_kind(k) : k est un type d'objet signé. | aucune (fonction du terme) | sans objet | aucune |
| sigprefix | 2 | sigprefix(k,x) : préfixe des octets signés. | aucune (fonction du terme) | sans objet | aucune |
| size | 1 | size(w) : nombre d'octets du message w reçu, avant décodage. | aucune (fonction du terme) | sans objet | aucune |
| srvname | 1 | srvname(pr) : nom de serveur du profil pr. | donnée du profil, fixée à l'enrôlement | initiale | aucune |
| subject | 1 | Champ du certificat PQ ou fonction de sa vérification, au sens du §3. | aucune (fonction du terme) | sans objet | aucune |
| tickets_sent | 1 | tickets_sent(s) : tickets de reprise émis sur s. | poignée de main de la connexion s | sans objet | aucune |
| tls_chain_ok | 2 | tls_chain_ok(f,sn) : la chaîne de la feuille d'empreinte f monte à une CA-TLS en vigueur dans sn et la feuille est dans sa fenêtre de validité. | GatewayTrustStateRead | CA active ou suivante | Ne contient ni révocation ni admission (IDE-01-P06 et IDE-03-P01 les portent). |
| tls_root | 2 | tls_root(sn,f) : la feuille f est une racine TLS de la gateway dans l'état du profil : feuille active, ou feuille suivante seulement si activation_at est atteint à l'instant de la lecture (§3.3). | OrionTrustStateRead | active ; suivante à partir de activation_at | Ne contient pas la révocation (IDE-01-P09). |
| tlsfp_gen | 2 | tlsfp_gen(p,gn) : empreinte TLS de la génération gn du pair p. | ClientGenerationCommitted (l'événement ne porte aucune empreinte) | la génération gn nommée, suivante comprise | aucune |
| tlsver | 1 | tlsver(s) : version TLS de s. | poignée de main de la connexion s | sans objet | aucune |
| u32 | 1 | u32(n) : encodage de n sur 4 octets. | aucune (fonction du terme) | sans objet | aucune |
| verifier_key | 1 | verifier_key(m) : clé sous laquelle la signature de m est vérifiée. | aucune (fonction du terme) | sans objet | aucune |
| version | 1 | version(x) : numéro de version porté par le message ou le certificat x. | aucune (fonction du terme) | sans objet | aucune |
| wf_cert | 1 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wf_commit | 1 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wf_confirmation | 1 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wf_object | 2 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wf_release | 1 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wf_request | 1 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wf_response | 1 | Objet bien formé du type nommé (domaine de l'injectivité). | aucune (fonction du terme) | sans objet | aucune |
| wgkey | 1 | wgkey(x) : clé WireGuard du profil ou du certificat x. | donnée du profil ou du certificat | sans objet | aucune |
| with_version | 2 | with_version(x,v) : x avec la version v. | aucune (fonction du terme) | sans objet | aucune |
| τ | 1 | τ(i) : heure de la trace à l'instant i. | horloge du modèle | sans objet | aucune |
<!-- END:definitions -->

## Couverture

<!-- BEGIN:couverture -->
| Obligation | Clause | Texte du catalogue | Propriétés | Note |
| --- | --- | --- | --- | --- |
| IDE-01 | C01 | Une session QUIC v5 utilise l'ALPN v5, TLS 1.3 mutuel | IDE-01-P01, IDE-01-P02, IDE-01-P12 |  |
| IDE-01 | C02 | et une authentification courante | IDE-01-P05, IDE-01-P06, IDE-01-P13 |  |
| IDE-01 | C03 | Ni reprise ni 0-RTT ne réintroduisent une identité ancienne | IDE-01-P03, IDE-01-P04, IDE-01-P06 |  |
| IDE-01 | C04 | Orion vérifie le nom | IDE-01-P07 |  |
| IDE-01 | C05 | et l'épinglage de la gateway | IDE-01-P08, IDE-01-P09, IDE-01-P10, IDE-01-P11 | P11 : une seule couche de la gateway compromise ; P10 : D-55-contrat. |
| IDE-02 | C01 | L'identité TLS admise détermine un unique pair avant le challenge | IDE-02-P01, IDE-02-P07 |  |
| IDE-02 | C02 | La clé WireGuard déclarée doit correspondre à ce pair | IDE-02-P08, IDE-02-P09 |  |
| IDE-02 | C03 | L'unicité des empreintes tient également au chargement | IDE-02-P02, IDE-02-P03, IDE-02-P05, IDE-02-P10, IDE-02-P11 | P02 et P03 : à l'admission ; P05 : au démarrage. |
| IDE-02 | C04 | et au rechargement | IDE-02-P04, IDE-02-P06 |  |
| IDE-03 | C01 | Côté gateway, TLS et PQ appartiennent à la même génération cliente admise | IDE-03-P01 |  |
| IDE-03 | C02 | Côté Orion, la leaf gateway est autorisée par le profil | IDE-03-P10, IDE-03-P12, IDE-03-P16 | P16 : l'identifiant de tentative par lequel P10 et P12 désignent l'état lu ne désigne qu'une tentative. |
| IDE-03 | C03 | et la transaction se lie à la leaf exacte employée | IDE-03-P09, IDE-03-P11, IDE-03-P13 |  |
| IDE-03 | C04 | Inclure le chevauchement | IDE-03-P04, IDE-03-P08, IDE-03-P15 | Atteignabilité du chevauchement : IDE-03-E02. |
| IDE-03 | C05 | et le retrait des identités côté v5 | IDE-03-P02, IDE-03-P03, IDE-03-P05, IDE-03-P06, IDE-03-P07, IDE-03-P14 | D-12 : P05 à P07 ; retrait côté Orion : P14. |
| IDE-04 | C01 | Le certificat PQ vérifie la version, le rôle | IDE-04-P01, IDE-04-P02 |  |
| IDE-04 | C02 | la série | IDE-04-P03 |  |
| IDE-04 | C03 | l'ancre | IDE-04-P04, IDE-04-P11 | P11 : réserve N-3, profil du registre. |
| IDE-04 | C04 | l'identité liée | IDE-04-P05 |  |
| IDE-04 | C05 | la fenêtre de validité | IDE-04-P06, IDE-04-P07, IDE-04-P10 | AMB-22, AMB-96. |
| IDE-04 | C06 | et la forme des clés | IDE-04-P08 |  |
| IDE-04 | C07 | L'empreinte canonique fait foi | IDE-04-P09, IDE-04-P11 |  |
| FIL-01 | C01 | Le décodage applique les tailles | FIL-01-P01, FIL-01-P04 |  |
| FIL-01 | C02 | représentations et champs autorisés | FIL-01-P02, FIL-01-P03, FIL-01-P08 |  |
| FIL-01 | C03 | ainsi que les contrôles cryptographiques d'entrée | FIL-01-P05, FIL-01-P10, FIL-01-P11, FIL-01-P12 | CT-52. |
| FIL-01 | C04 | Les versions, modes, représentations et champs incompatibles sont rejetés | FIL-01-P06, FIL-01-P07 |  |
| FIL-01 | C05 | avant mutation du slot | non couvert : Manque déclaré : « rejeté avant mutation du slot » est un ordre d'événements du serveur, et aucun lot porteur de FIL-01 (RUST-01 fonctions, RUST-05 comportements indéfinis) ne le vérifie. Énoncé à porter : SlotReserved(p,t,…)@i ⇒ une TlsFingerprintResolved, une RequestReceived et une RequestChecksPassed(ranks_1_12) de la même connexion du pair p, avant i. (propriétaire PROP-ETAT) |  |
| FIL-02 | C01 | Les octets authentifiés distinguent les objets | FIL-02-P01, FIL-02-P02, FIL-02-P07 |  |
| FIL-02 | C02 | et les versions | FIL-02-P03 |  |
| FIL-02 | C03 | Les longueurs, champs optionnels et règles de canonisation empêchent deux objets de sens différent d'être vérifiés comme un même objet | FIL-02-P04, FIL-02-P05, FIL-02-P06, FIL-02-P08, FIL-02-P09, FIL-02-P10, FIL-02-P11 | Domaine de l'injectivité : objets bien formés d'une même version ; requête, réponse, confirmation, commit, libération dans le tunnel, certificats client et gateway. L'info HKDF du §10 n'est pas énoncée ici (PROP-CLE ; l'écart (a) est clos par D-60). |
| FIL-03 | C01 | Orion refuse un délai de confirmation hors de `[1, 45]` secondes | FIL-03-P01, FIL-03-P06 |  |
| FIL-03 | C02 | et une durée de PSK incompatible avec le mode | FIL-03-P02, FIL-03-P03 |  |
| FIL-03 | C03 | même dans une réponse correctement signée | FIL-03-P01, FIL-03-P02, FIL-03-P03 | Profil ADV-G-MLDSA. |
| FIL-03 | C04 | Les champs propres au mode sont mutuellement exclusifs | FIL-03-P04, FIL-03-P05 |  |
| AUT-01 | C01 | La requête engage la transaction | AUT-01-P01, AUT-01-P07, AUT-01-P08, AUT-01-P20, AUT-01-P22 |  |
| AUT-01 | C02 | le challenge | AUT-01-P02 |  |
| AUT-01 | C03 | le mode | AUT-01-P01, AUT-01-P20, AUT-01-P22 |  |
| AUT-01 | C04 | le matériel de clé | AUT-01-P03 |  |
| AUT-01 | C05 | les deux identités WireGuard | AUT-01-P04, AUT-01-P05 |  |
| AUT-01 | C06 | la gateway attendue | AUT-01-P05, AUT-01-P09, AUT-01-P17, AUT-01-P19 | P09 : choix d'Orion ; P19 : RPL-09. |
| AUT-01 | C07 | et les certificats visés | AUT-01-P06, AUT-01-P05 |  |
| AUT-01 | C08 | La réponse correspond à la requête | AUT-01-P10, AUT-01-P15, AUT-01-P16, AUT-01-P18, AUT-01-P19, AUT-01-P22, AUT-01-P23 |  |
| AUT-01 | C09 | et engage notamment le ciphertext | AUT-01-P13, AUT-01-P21 |  |
| AUT-01 | C10 | le mode | AUT-01-P11 |  |
| AUT-01 | C11 | les identités | AUT-01-P12 |  |
| AUT-01 | C12 | et les délais signés | AUT-01-P14, AUT-01-P21 |  |
| AUT-02 | C01 | Confirmation et commit correspondent à la même transaction et au même challenge | AUT-02-P01, AUT-02-P02, AUT-02-P07, AUT-02-P08, AUT-02-P09 |  |
| AUT-02 | C02 | avec le signataire | AUT-02-P03, AUT-02-P10 |  |
| AUT-02 | C03 | et le domaine attendus | AUT-02-P04, AUT-02-P11 |  |
| AUT-02 | C04 | Relier ces garanties aux messages précédents | AUT-02-P05, AUT-02-P07 |  |
| AUT-02 | C05 | et à la génération courante du slot | AUT-02-P06, AUT-02-P12 |  |
| AUT-03 | C01 | Orion installe le candidat | AUT-03-P02, AUT-03-P03 |  |
| AUT-03 | C02 | et obtient le handshake attendu | AUT-03-P04, AUT-03-P05, AUT-03-P09, AUT-03-P10 | La preuve par handshake appartient à ETAT-03 : voir la frontière. |
| AUT-03 | C03 | avant d'envoyer la confirmation | AUT-03-P01 |  |
| AUT-03 | C04 | Il déclare la négociation terminée après vérification du commit | AUT-03-P06, AUT-03-P07, AUT-03-P08 | D-47. |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### IDE-01

#### IDE-01-P01 : Une session acceptée par la gateway est en TLS 1.3 avec l'ALPN v5.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-10. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ tlsver(s) = tls13 ∧ alpn(s) = alpn_v5
```

- Portée : une gateway, une connexion.
- Trace nominale : Une connexion authentifiée avec tlsver tls13 et alpn alpn_v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée en TLS 1.2 ou sous un autre ALPN : la configuration serveur accepte une autre version ou un autre protocole applicatif.
- Mutation : Le serveur autorise TLS 1.2 ou retire la contrainte ALPN. Attendu : IDE-01-P01 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:339`, `crates/aether-key-negotiation/src/endpoint.rs:344`). Le serveur n'annonce que TLS 1.3 ; l'ALPN est posé deux lignes plus bas.

#### IDE-01-P02 : Une session acceptée par Orion est en TLS 1.3 avec l'ALPN v5.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-10. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ tlsver(s) = tls13 ∧ alpn(s) = alpn_v5
```

- Portée : une gateway, une connexion.
- Trace nominale : Une connexion authentifiée côté Orion avec tlsver tls13 et alpn alpn_v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion que le client Orion termine en TLS 1.2 ou sous un autre ALPN.
- Mutation : Le client autorise TLS 1.2 ou retire l'ALPN. Attendu : IDE-01-P02 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:446`, `crates/aether-key-negotiation/src/endpoint.rs:451`). Le client n'annonce que TLS 1.3, puis son ALPN.

#### IDE-01-P03 : La gateway n'accepte ni reprise de session ni données 0-RTT.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-06. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ ¬resumed(s) ∧ early_bytes(s) = 0 ∧ tickets_sent(s) = 0
```

- Portée : une gateway, deux connexions successives du même client.
- Trace nominale : Une connexion authentifiée par une poignée de main complète, sans billet ni donnée anticipée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée par reprise, ou portant des octets 0-RTT : tickets émis, early data autorisé.
- Mutation : La gateway émet des billets TLS 1.3 et autorise des octets 0-RTT. Attendu : IDE-01-P03 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:350`, `crates/aether-key-negotiation/src/endpoint.rs:351`). Les billets sont désactivés et la taille des données anticipées est nulle.

#### IDE-01-P04 : Orion refuse de reprendre une session TLS.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-06. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ ¬resumed(s) ∧ early_bytes(s) = 0
```

- Portée : une gateway, deux connexions successives d'Orion.
- Trace nominale : Une connexion authentifiée côté Orion par poignée de main complète.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion qu'Orion termine par reprise : le magasin de sessions du client est actif.
- Mutation : Le client réactive la reprise. Attendu : IDE-01-P04 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:456`). La reprise est désactivée sur le client.

#### IDE-01-P05 : La gateway n'authentifie un client que sous les CA et l'état de confiance en vigueur à l'ouverture.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-07. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-TLS, ADV-NET. Obtient : ADV-C-TLS : la clé TLS du client lui permet d'ouvrir une connexion ; ADV-NET : copie les messages. Présente : ouvre la connexion avec le certificat du client ; ne présente aucune requête signée.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ ∃ j,snap. GatewayTrustStateRead(s,pt_conn,snap)@j ∧ j < i ∧ tls_chain_ok(fp,snap)
```

- Portée : une gateway, un client, une rotation de CA-TLS.
- Trace nominale : Lecture de l'état de confiance à l'ouverture, puis authentification d'une chaîne valable sous cet état.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée dont la chaîne ne se vérifie sous aucun instantané lu : certificat sous une CA retirée, ou vérificateur configuré une fois pour toutes.
- Mutation : La gateway garde le vérificateur du démarrage et ne relit pas l'état de confiance. Attendu : IDE-01-P05 contredite après une rotation de CA-TLS ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P06 : Une connexion authentifiée suppose que l'instantané lu au contrôle ne porte pas la révocation de l'empreinte.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-TLS. Obtient : la clé TLS du client révoqué (ou l'ancien certificat) ; l'adversaire détient la clé après la révocation. Présente : reconnexion avec l'ancien certificat, sans reprise (P03).

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ ∃ j,snap. GatewayTrustStateRead(s,pt_conn,snap)@j ∧ j < i ∧ ¬revoked(fp,snap)
```

- Portée : une gateway, un client révoqué puis une nouvelle connexion.
- Trace nominale : Aucune trace : la révocation précède la connexion et la connexion est refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01, IDE-01-E02.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : La gateway n'applique pas la décision de révocation à l'ouverture de connexion. Attendu : IDE-01-P06 contredite ; IDE-01-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P07 : Orion n'authentifie la gateway que sous le nom du profil.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS, ADV-NET. Obtient : ADV-G-TLS : la clé TLS d'une autre gateway sous la même CA (ou la sienne) ; ADV-NET : redirection du trafic. Présente : termine la connexion d'Orion avec un certificat de gateway portant un autre nom.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ san(gfp) = srvname(prof(s))
```

- Portée : un profil, une gateway.
- Trace nominale : Une connexion dont la feuille porte le nom du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée dont la feuille porte un autre nom : le client vérifie la chaîne sans le nom.
- Mutation : Le client vérifie la chaîne sans comparer le nom. Attendu : IDE-01-P07 contredite ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P08 : Avec un état de confiance, la feuille TLS de la gateway est une racine de l'état lu pour la tentative, jamais l'épinglage d'enrôlement.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS, ADV-TRUST. Obtient : ADV-G-TLS : la clé TLS d'une ancienne feuille ; ADV-TRUST : l'état de confiance change entre deux connexions. Présente : termine la connexion d'Orion avec l'ancienne feuille.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;att(s))@j ∧ j < i ∧ tls_root(snap,gfp)
```

- Portée : un profil avec état de confiance, plusieurs tentatives, plusieurs connexions par tentative, un renouvellement de la feuille.
- Trace nominale : Lecture de l'état, puis connexion dont la feuille est une racine de l'état.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion qui authentifie une feuille que l'état lu dans sa tentative ne donne pas pour racine : feuille d'enrôlement écartée, ou état gardé d'une tentative précédente sans lecture dans la tentative.
- Mutation : Le client retombe sur l'épinglage d'enrôlement quand l'état ne contient pas la feuille. Attendu : IDE-01-P08 contredite après renouvellement de la feuille ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:385`, `crates/orion-core/src/key_negotiation.rs:1204`). Les racines viennent de l'état de confiance quand il existe, sinon de l'épinglage d'enrôlement. Orion lit l'état une fois par tentative, avant toute connexion (prepare_for_profile_via) ; les connexions de la tentative (course d'adresses, seconde cible après `rejected`) emploient ce même instantané (prepare).

#### IDE-01-P09 : Orion refuse une gateway quand l'état de confiance lu pour la tentative est illisible ou révoque la feuille.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-TRUST, ADV-G-TLS. Obtient : ADV-TRUST : l'état de confiance est corrompu ou révoque la feuille ; ADV-G-TLS : la clé de la feuille révoquée. Présente : termine la connexion avec la feuille révoquée.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;att(s))@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap)
```

- Portée : un profil avec état de confiance, plusieurs tentatives, plusieurs connexions par tentative.
- Trace nominale : Lecture d'un état lisible, feuille non révoquée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée alors que l'état lu dans sa tentative est illisible ou révoque la feuille, ou sans lecture dans la tentative.
- Mutation : Le client traite l'état illisible comme absent et se rabat sur l'épinglage. Attendu : IDE-01-P09 contredite ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P10 : Un profil sans état de confiance n'authentifie que son épinglage d'enrôlement.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-07. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS. Obtient : la clé TLS d'une autre feuille de la même CA. Présente : termine la connexion d'Orion avec cette feuille.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ ¬has_trust_state(prof(s)) ⇒ gfp = enrol_pin(prof(s))
```

- Portée : un profil sans état de confiance.
- Trace nominale : Connexion dont la feuille est l'épinglage d'enrôlement.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E03.
- Réfutation : Une connexion qui authentifie une feuille autre que l'épinglage : le client accepte toute feuille sous la CA du profil.
- Mutation : Le client accepte toute feuille signée par la CA d'enrôlement. Attendu : IDE-01-P10 contredite ; IDE-01-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P11 : Orion ne termine pas avec une gateway usurpée sur la seule clé TLS de la gateway.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-29. Lots porteurs : TAM-02.
Contrat : §13 étape 7, §17.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway ; ADV-G-MLDSA : la clé ML-DSA de la gateway. Présente : ADV-G-TLS : termine la connexion d'Orion avec la feuille ; ADV-G-MLDSA : présente des messages signés sur une connexion qu'il ne peut pas terminer.

```text
∀ t,s0,c,g,i,j. OrionDeclaredUp(t)@j ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ p,gen,m,k. CommitSigned(p,t,c,gen,m;g)@k ∧ k < i ∧ g = gw(prof(s0))
```

- Portée : un profil, une gateway, un adversaire qui termine la connexion.
- Trace nominale : Une négociation terminée dont le commit a été signé par la gateway du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Orion déclare Up sans commit signé par la gateway du profil : l'adversaire avec la clé TLS de la gateway termine la connexion, répond sans clé ML-DSA, et Orion accepte.
- Mutation : Orion ne vérifie plus la signature du commit. Attendu : IDE-01-P11 contredite sous ADV-G-TLS ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P12 : Sans divulgation de la clé TLS de la gateway, la feuille authentifiée par Orion est celle de la gateway du profil.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-06. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-MLDSA. Obtient : la clé ML-DSA de la gateway ; pas sa clé TLS. Présente : tente de répondre sur la connexion d'Orion sans la terminer.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s)),dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ leaf_of(gfp) = gw(prof(s))
```

- Portée : un profil, une gateway.
- Trace nominale : Une même connexion authentifiée aux deux bouts, terminée par la gateway du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : Orion accepte une feuille sans clé privée correspondante (vérification de signature de la poignée de main retirée). Attendu : IDE-01-P12 contredite ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P13 : Un canal authentifié côté gateway, clé TLS du client non divulguée, a été ouvert par une négociation d'Orion sur cette connexion.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-08. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-WG, ADV-NET. Obtient : ADV-C-WG : la clé WireGuard du client ; ADV-NET : le réseau. Présente : une ouverture de connexion sans la clé TLS du client.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ∧ honnete(owner(fp)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,owner(fp),dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ pr,r,n,na,k,gfp,a,j. OrionNegotiationStarted(pr,r,n;na)@k ∧ ChannelAuthenticatedAtOrion(s,gfp,a)@j ∧ k < j ∧ j < i ∧ pr = prof(s) ∧ presents(pr,fp)
```

- Portée : un client, une gateway.
- Trace nominale : Une négociation démarrée par Orion avant l'authentification du client.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Un canal authentifié sans démarrage d'Orion correspondant : l'adversaire avec la seule clé ML-DSA du client obtient une authentification de canal.
- Mutation : La gateway accepte une signature ML-DSA en place du certificat TLS client. Attendu : IDE-01-P13 contredite sous ADV-C-MLDSA ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-E01 : Une session v5 nominale : canal mutuel, état de confiance lu, négociation terminée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-06. Lots porteurs : TAM-02, RUST-10.
Contrat : §4.1, §3.3.
Adversaire : ADV-NET, ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-C-MLDSA, ADV-C-WG, ADV-TRUST. Obtient : aucun objet adverse : trace nominale, atteignable sous chaque profil qui n'agit pas. Présente : aucun.

```text
∃ s,fp,sd,gfp,pa,sn,sn2,pr,r,n,p,t,c0,gen,m,g,a,b,c,d,e,f,h,k. honnete(p) ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@a ∧ ChannelAuthenticatedAtOrion(s,gfp,pa)@b ∧ GatewayTrustStateRead(s,pt_conn,sn)@c ∧ OrionTrustStateRead(pr,pt_conn,sn2;att(s))@d ∧ OrionNegotiationStarted(pr,r,n;att(s))@e ∧ CommitSigned(p,t,c0,gen,m;g)@f ∧ CommitVerifiedByOrion(t,accepted;s,c0,g)@h ∧ OrionDeclaredUp(t)@k ∧ e < a ∧ a < f ∧ f < h ∧ h < k
```

- Portée : une gateway, un client, une session honnête.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-01-E02 : Une identité révoquée est refusée à l'ouverture après la décision de révocation.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-TLS. Obtient : la clé TLS du client révoqué. Présente : reconnexion avec l'ancien certificat.

```text
∃ s,fp,e,x,snap,j,k. TrustRevocationDecided(fp,e,x)@j ∧ GatewayTrustStateRead(s,pt_conn,snap)@k ∧ j < k ∧ revoked(fp,snap) ∧ ¬(∃ sd,l. ChannelAuthenticatedAtGateway(s,fp,sd)@l)
```

- Portée : un client, une révocation.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. TrustRevocationDecided(f1,1,0) ; 37. GatewayTrustStateRead(s6,pt_conn,gr6)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-01-E03 : Un profil sans état de confiance authentifie son épinglage d'enrôlement.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-07. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS. Obtient : la clé TLS de la feuille d'enrôlement. Présente : connexion nominale.

```text
∃ s,gfp,a,pr,i. honnete(p1_of(pr)) ∧ ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ ¬has_trust_state(pr) ∧ gfp = enrol_pin(pr) ∧ pr = prof(s)
```

- Portée : un profil antérieur au §19.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. ChannelAuthenticatedAtOrion(s20,gl2,pin)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### IDE-02

#### IDE-02-P01 : Toute émission de challenge est précédée de la résolution de l'empreinte TLS en un pair.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TLA-08.
Contrat : §5.3, §13 étape 3.
Adversaire : ADV-C-TLS, ADV-NET. Obtient : ADV-C-TLS : un certificat valable sous la CA mais non admis, ou admis à un autre pair ; ADV-NET : copie les messages. Présente : ouvre une connexion et demande un challenge.

```text
∀ g,s,c,b,p,i. ChallengeIssued(g,s,c,b,p)@i ⇒ ∃ fp,j. TlsFingerprintResolved(s,fp,p)@j ∧ j < i
```

- Portée : une gateway, deux pairs, un client inconnu.
- Trace nominale : Résolution de l'empreinte du client en p, puis émission du challenge pour p.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Un ChallengeIssued sans résolution antérieure, ou pour un pair différent de celui résolu : le challenge est émis avant la recherche du pair.
- Mutation : La gateway émet le challenge avant de résoudre l'empreinte TLS. Attendu : IDE-02-P01 contredite ; IDE-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:357`). La résolution précède la création du challenge dans handle_connection.

#### IDE-02-P02 : Une empreinte TLS appartient à un seul pair à l'admission, génération active et suivante comprises.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis qui demande l'admission avec le certificat d'un autre. Présente : demande d'admission ou de rechargement.

```text
∀ w,w2,f,q,q2,gn,gn2,fl,fl2,ka,ka2,re,re2,i,j. PeerAdmitted(w,f,q,gn,fl,ka,re)@i ∧ PeerAdmitted(w2,f,q2,gn2,fl2,ka2,re2)@j ∧ i < j ∧ ¬(∃ k,x,rv,rm,ad,sr. i < k ∧ k < j ∧ (PeerRemoveIssued(w,x)@k ∨ (NetworkConfigReloaded(rv,rm,ad,sr)@k ∧ removed(w,rm)))) ⇒ w = w2
```

- Portée : une gateway, trois pairs, une génération suivante.
- Trace nominale : Deux admissions de pairs distincts sous des empreintes TLS distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Deux admissions sans retrait intermédiaire avec la même empreinte TLS pour deux pairs : la comparaison d'unicité ignore la génération suivante.
- Mutation : Le contrôle d'unicité ne compare pas les empreintes de la génération suivante. Attendu : IDE-02-P02 contredite par une admission de la génération suivante identique à celle d'un autre pair ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P03 : Une empreinte PQ appartient à un seul pair à l'admission, génération active et suivante comprises.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis qui demande l'admission avec la leaf PQ d'un autre. Présente : demande d'admission ou de rechargement.

```text
∀ w,w2,f,f2,q,gn,gn2,fl,fl2,ka,ka2,re,re2,i,j. PeerAdmitted(w,f,q,gn,fl,ka,re)@i ∧ PeerAdmitted(w2,f2,q,gn2,fl2,ka2,re2)@j ∧ i < j ∧ ¬(∃ k,x,rv,rm,ad,sr. i < k ∧ k < j ∧ (PeerRemoveIssued(w,x)@k ∨ (NetworkConfigReloaded(rv,rm,ad,sr)@k ∧ removed(w,rm)))) ⇒ w = w2
```

- Portée : une gateway, trois pairs, une génération suivante.
- Trace nominale : Deux admissions de pairs distincts sous des empreintes PQ distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Deux admissions sans retrait intermédiaire avec la même empreinte PQ pour deux pairs.
- Mutation : Le contrôle d'unicité ne porte que sur les empreintes TLS. Attendu : IDE-02-P03 contredite ; IDE-02-P02 reste établie.
- Rust : examinée à `f9555c87` (`crates/aether/src/config.rs:1008`). Le contrôle d'unicité de la configuration compare séparément les empreintes TLS et PQ.

#### IDE-02-P04 : Après un rechargement accepté, tout instantané lu attribue chaque empreinte à un seul pair.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis dont l'entrée rechargée reprend l'empreinte d'un autre. Présente : fichier de configuration rechargé.

```text
∀ rv,rm,ad,sr,i,s,pt,snap,j. NetworkConfigReloaded(rv,rm,ad,sr)@i ∧ GatewayTrustStateRead(s,pt,snap)@j ∧ i < j ⇒ ¬(∃ w,w2,f. admits_tls(snap,w,f) ∧ admits_tls(snap,w2,f) ∧ w ≠ w2) ∧ ¬(∃ v,v2,q. admits_pq(snap,v,q) ∧ admits_pq(snap,v2,q) ∧ v ≠ v2)
```

- Portée : une gateway, un rechargement à chaud.
- Trace nominale : Un rechargement sans doublon d'empreinte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01, IDE-02-E02.
- Réfutation : Un rechargement réussi après lequel deux pairs vivants partagent une empreinte TLS ou PQ, active ou suivante.
- Mutation : Le rechargement ne revérifie que les pairs ajoutés contre eux-mêmes, non contre les pairs conservés. Attendu : IDE-02-P04 contredite ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P05 : Après le démarrage de la gateway, tout instantané lu attribue chaque empreinte à un seul pair.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis dont l'entrée persistée répète une empreinte (édition locale). Présente : redémarrage de la gateway.

```text
∀ b,i,s,pt,snap,j. ProcessStarted(gateway_proc,b)@i ∧ GatewayTrustStateRead(s,pt,snap)@j ∧ i < j ⇒ ¬(∃ w,w2,f. admits_tls(snap,w,f) ∧ admits_tls(snap,w2,f) ∧ w ≠ w2) ∧ ¬(∃ v,v2,q. admits_pq(snap,v,q) ∧ admits_pq(snap,v2,q) ∧ v ≠ v2)
```

- Portée : une gateway, un démarrage sur configuration à doublon.
- Trace nominale : Un démarrage dont la configuration ne répète aucune empreinte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Un démarrage sur une configuration qui répète une empreinte TLS ou PQ (le chargement initial ne contrôle pas l'unicité).
- Mutation : Le chargement initial retire le contrôle d'unicité et ne le garde qu'au rechargement. Attendu : IDE-02-P05 contredite ; IDE-02-P04 reste établie.
- Rust : examinée à `f9555c87` (`crates/aether/src/config.rs:1008`, `crates/aether/src/config.rs:1066`). La validation des identités des pairs refuse un doublon par genre d'empreinte.

#### IDE-02-P06 : Un rechargement refusé laisse les attributions d'empreintes identiques entre son entrée et son échec.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-FAULT. Obtient : ADV-FAULT : l'échec du rechargement est le défaut subi. Présente : fichier rechargé.

```text
∀ r,pa,i. NetworkConfigReloadFailed(r,pa)@i ⇒ ∃ sn1,sn2,a,b. GatewayTrustStateRead(none,pt_reload_entry,sn1)@a ∧ GatewayTrustStateRead(none,pt_reload_failed,sn2)@b ∧ a < b ∧ b < i ∧ ¬(∃ sn3,c. GatewayTrustStateRead(none,pt_reload_entry,sn3)@c ∧ a < c ∧ c < i) ∧ ¬(∃ w,f. admits_tls(sn1,w,f) ∧ ¬admits_tls(sn2,w,f)) ∧ ¬(∃ w,f. admits_tls(sn2,w,f) ∧ ¬admits_tls(sn1,w,f)) ∧ ¬(∃ v,q. admits_pq(sn1,v,q) ∧ ¬admits_pq(sn2,v,q)) ∧ ¬(∃ v,q. admits_pq(sn2,v,q) ∧ ¬admits_pq(sn1,v,q))
```

- Portée : une gateway, un rechargement à doublon, sous H-RELOAD-SER (hypothèse proposée, non admise).
- Trace nominale : Un rechargement refusé qui laisse les pairs vivants inchangés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet) ; H-RELOAD-SER (hypothèse proposée par ce lot, non admise (proposed_hypotheses) : Entre l'instantané d'entrée (pt_reload_entry) et l'instantané d'échec (pt_reload_failed) d'un rechargement refusé, aucune opération autre que ce rechargement ne modifie les attributions d'empreintes TLS et PQ aux pairs.).
- Atteignabilité : IDE-02-E02.
- Réfutation : Un rechargement refusé dont l'instantané d'échec diffère de l'instantané d'entrée : application partielle avant le refus.
- Mutation : Le rechargement applique les ajouts puis refuse à la première vérification d'unicité. Attendu : IDE-02-P06 contredite ; IDE-02-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P07 : La résolution d'empreinte désigne le seul propriétaire de l'empreinte.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02.
Contrat : §5.3.
Adversaire : ADV-C-TLS, ADV-PEER. Obtient : ADV-C-TLS : la clé TLS d'un pair admis ; ADV-PEER : ses propres clés. Présente : ouvre une connexion et déclare dans la requête la clé WireGuard d'un autre pair.

```text
∀ s,fp,p,i. TlsFingerprintResolved(s,fp,p)@i ⇒ p ≠ none ∧ p = owner(fp)
```

- Portée : une gateway, deux pairs.
- Trace nominale : Résolution de l'empreinte d'un pair admis en ce pair.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : La gateway recherche le pair par la clé WireGuard déclarée de la requête. Attendu : IDE-02-P07 contredite ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P08 : La clé WireGuard déclarée par la requête acceptée est celle du pair résolu.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TAM-07.
Contrat : §5.3, §13 étape 4 rang 3.
Adversaire : ADV-PEER, ADV-C-TLS. Obtient : ADV-PEER : sa propre requête signée déclarant la clé WireGuard d'un autre pair ; ADV-C-TLS : seulement la connexion. Présente : la requête signée par le pair malveillant sur sa propre connexion.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,pr,i,j. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ TlsFingerprintResolved(s,fp,pr)@j ⇒ cwg(req) = p ∧ pr = p
```

- Portée : une gateway, deux pairs.
- Trace nominale : Requête déclarant la clé WireGuard du pair résolu, acceptée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01, IDE-02-E03.
- Réfutation : Une acceptation dont la clé déclarée diffère du pair résolu : la gateway ne compare pas, ou compare à la clé du certificat PQ.
- Mutation : La gateway retire la comparaison de la clé WireGuard déclarée au pair résolu. Attendu : IDE-02-P08 contredite ; IDE-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:525`). La comparaison avec le pair résolu précède la préparation.

#### IDE-02-P09 : Un commit signé pour un pair l'est sur la connexion de l'empreinte TLS de ce pair.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TAM-07.
Contrat : §5.3, §17.
Adversaire : ADV-C-TLS, ADV-C-WG, ADV-PEER. Obtient : ADV-C-TLS : la clé TLS d'un pair ; ADV-C-WG : sa clé WireGuard ; ADV-PEER : ses propres clés. Présente : une requête sur une connexion dont l'empreinte appartient à un autre pair.

```text
∀ p,t,c,gen,m,g,s,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ owner(fp) = p
```

- Portée : une gateway, deux pairs, un adversaire détenant la clé TLS d'un pair.
- Trace nominale : Commit signé pour p sur la connexion de l'empreinte de p.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Un commit signé pour p sur la connexion dont l'empreinte appartient à q ≠ p.
- Mutation : La gateway lie le slot à la clé déclarée sans comparer au propriétaire de l'empreinte. Attendu : IDE-02-P09 contredite ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-E01 : Un pair admis ouvre une connexion, est résolu, reçoit un challenge, obtient un commit ; chargement, rechargement et retrait nominaux.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TAM-02, TAM-07, TLA-08.
Contrat : §5.3, §3.3.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-FAULT, ADV-C-WG, ADV-TRUST. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,s,c,b,p,fp,sd,q,gn,fl,ka,re,t,m,tgt,ts,req,gen,a,r,h,d,e,f,z,pt,snap,o. GatewayTrustStateRead(s,pt,snap)@o ∧ ProcessStarted(gateway_proc,b)@z ∧ PeerAdmitted(p,fp,q,gn,fl,ka,re)@d ∧ TlsFingerprintResolved(s,fp,p)@r ∧ ChallengeIssued(g,s,c,b,p)@a ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@h ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@e ∧ CommitSigned(p,t,c,gen,m;g)@f ∧ z < d ∧ d < r ∧ r < a ∧ a < e ∧ e < f
```

- Portée : une gateway, deux pairs.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-02-E02 : Un rechargement avec doublon d'empreinte est refusé, puis un rechargement valide réussit.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER, ADV-FAULT. Obtient : ADV-PEER : l'entrée en doublon. Présente : fichier rechargé.

```text
∃ r2,pa,rv,rm,ad,sr,sn1,sn2,s3,pt3,sn3,a,b,x,y,z. GatewayTrustStateRead(none,pt_reload_entry,sn1)@a ∧ GatewayTrustStateRead(none,pt_reload_failed,sn2)@b ∧ NetworkConfigReloadFailed(r2,pa)@x ∧ NetworkConfigReloaded(rv,rm,ad,sr)@y ∧ GatewayTrustStateRead(s3,pt3,sn3)@z ∧ a < b ∧ b < x ∧ x < y ∧ y < z ∧ dup_fps(r2)
```

- Portée : une gateway, deux pairs, un fichier à doublon.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 4. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 5. NetworkConfigReloadFailed(rr1,pa1) ; 6. NetworkConfigReloaded(rv2,none_removed,none_added,file) ; 7. GatewayTrustStateRead(s3,pt_conn,gc2)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-02-E03 : Une requête déclarant la clé d'un autre pair est refusée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TAM-07.
Contrat : §5.3.
Adversaire : ADV-PEER, ADV-C-TLS. Obtient : ADV-PEER : sa requête déclarant la clé d'un autre pair. Présente : sur sa propre connexion.

```text
∃ s,t,req,fp,pr,code,why,r,l,j. TlsFingerprintResolved(s,fp,pr)@j ∧ RequestReceived(s,t;req)@r ∧ RequestRejected(s,wireguard_key,code,why)@l ∧ j < r ∧ r < l ∧ cwg(req) ≠ pr
```

- Portée : une gateway, deux pairs.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. PeerAdmitted(p2,f5,pf5,1,hybrid,25,false) ; 4. GatewayTrustStateRead(s50,pt_conn,gc_s50) ; 5. TlsFingerprintResolved(s50,f5,p2) ; 6. ChannelAuthenticatedAtGateway(s50,f5,client) ; 7. ChallengeIssued(g1,s50,c50,b1,p2) ; 8. RequestReceived(s50,t50;r50) ; 9. RequestRejected(s50,wireguard_key,none,other_key) ; 10. QuicConnectionClosed(s50,gateway,rejected)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-02-P10 : L'instantané lu par la gateway n'admet jamais la même empreinte TLS pour deux pairs, générations active, suivante et en attente comprises.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TLA-08.
Contrat : §3.3 ; ROTATION-CERTIFICATS §7.3.
Adversaire : ADV-PEER, ADV-TRUST. Obtient : ADV-PEER : la génération suivante de son certificat ; ADV-TRUST : l'état de confiance en chevauchement. Présente : une génération suivante portant l'empreinte d'un autre pair.

```text
∀ s,pt,snap,w,w2,f,i. GatewayTrustStateRead(s,pt,snap)@i ∧ admits_tls(snap,w,f) ∧ admits_tls(snap,w2,f) ⇒ w = w2
```

- Portée : une gateway, trois pairs, une génération suivante.
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : La gateway n'applique pas l'unicité aux générations suivantes ou en attente (TLS).
- Mutation : La gateway n'applique pas l'unicité aux générations suivantes ou en attente (TLS). Attendu : IDE-02-P10 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P11 : L'instantané lu par la gateway n'admet jamais la même empreinte PQ pour deux pairs, générations active, suivante et en attente comprises.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TLA-08.
Contrat : §3.3 ; ROTATION-CERTIFICATS §7.3.
Adversaire : ADV-PEER, ADV-TRUST. Obtient : ADV-PEER : la génération suivante de son certificat ; ADV-TRUST : l'état de confiance en chevauchement. Présente : une génération suivante portant l'empreinte d'un autre pair.

```text
∀ s,pt,snap,w,w2,f,i. GatewayTrustStateRead(s,pt,snap)@i ∧ admits_pq(snap,w,f) ∧ admits_pq(snap,w2,f) ⇒ w = w2
```

- Portée : une gateway, trois pairs, une génération suivante.
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : La gateway n'applique pas l'unicité aux générations suivantes ou en attente (PQ).
- Mutation : La gateway n'applique pas l'unicité aux générations suivantes ou en attente (PQ). Attendu : IDE-02-P11 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-E04 : Un pair est admis, retiré puis réadmis.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TAM-02, TAM-07, TLA-08.
Contrat : §3.3.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-FAULT, ADV-C-WG. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ w,pt,fp,q,gn,fl,ka,re,re2,x,y,z. PeerAdmitted(w,fp,q,gn,fl,ka,re)@x ∧ PeerRemoveIssued(w,pt)@y ∧ PeerAdmitted(w,fp,q,gn,fl,ka,re2)@z ∧ x < y ∧ y < z
```

- Portée : une gateway, deux pairs.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. PeerRemoveIssued(p1,cli) ; 4. SlotRevoked(p1,0,0,none) ; 5. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. À établir.

### IDE-03

#### IDE-03-P01 : TLS et PQ d'une requête acceptée appartiennent à une même admission du pair.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-09, TLA-08.
Contrat : §3.3.
Adversaire : ADV-C-TLS, ADV-PEER. Obtient : ADV-C-TLS : la clé TLS de la génération N ; ADV-PEER : ses propres clés des deux générations. Présente : une requête signée sous la PQ N+1 sur la connexion TLS N.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ ((∃ gn,fl,ka,re,j. PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ j < i) ∨ (∃ gn,ca,j. ClientGenerationCommitted(p,gn,ca)@j ∧ j < i ∧ tlsfp_gen(p,gn) = fp ∧ pqfp_gen(p,gn) = cfp(req)))
```

- Portée : une gateway, un pair, deux générations.
- Trace nominale : Admission (p,fp,q), requête portant la feuille q sur la connexion fp.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E02.
- Réfutation : Une requête acceptée dont l'empreinte TLS et l'empreinte PQ n'appartiennent pas à une même admission : TLS de la génération N, PQ de la génération N+1.
- Mutation : La gateway vérifie l'empreinte TLS et l'empreinte PQ contre deux ensembles indépendants. Attendu : IDE-03-P01 contredite par un mélange de générations ; IDE-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/certificates/state/client_identity.rs:486`). La paire est résolue sur l'identité du client (génération active ou suivante dès l'activation).

#### IDE-03-P02 : Une requête acceptée suppose que l'instantané lu à la requête ne retire pas la génération.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §7.3 de ROTATION-CERTIFICATS.
Adversaire : ADV-C-TLS, ADV-TRUST. Obtient : ADV-C-TLS : la clé TLS de l'ancienne génération ; ADV-TRUST : la rotation décidée. Présente : une requête signée avec l'ancienne génération après not_after.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ ∃ j,snap. GatewayTrustStateRead(s,pt_request,snap)@j ∧ j < i ∧ ¬retired(snap,p,fp,cfp(req))
```

- Portée : une gateway, un pair, une rotation.
- Trace nominale : Acceptation sous la génération courante avant not_after.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : La gateway retombe sur les empreintes de network.toml quand le registre ne résout plus l'identité. Attendu : IDE-03-P02 contredite pour la génération d'enrôlement retirée ; IDE-03-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P03 : Une requête acceptée suppose que l'instantané lu à la requête ne révoque ni l'empreinte TLS ni l'empreinte PQ.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §3.4.
Adversaire : ADV-C-TLS, ADV-TRUST. Obtient : ADV-C-TLS : la clé TLS de l'identité révoquée ; ADV-TRUST : la décision de révocation. Présente : reconnexion et requête avec l'identité révoquée.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ ∃ j,snap. GatewayTrustStateRead(s,pt_request,snap)@j ∧ j < i ∧ ¬revoked(fp,snap) ∧ ¬revoked(cfp(req),snap)
```

- Portée : une gateway, un pair, une révocation.
- Trace nominale : Aucune trace : la révocation précède et la requête est refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E05.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : La gateway ne consulte pas les révocations à la requête. Attendu : IDE-03-P03 contredite ; IDE-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P04 : Une génération suivante n'est admise qu'à partir de son activation.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-09, TLA-08.
Contrat : §4.1 et §7.3 de ROTATION-CERTIFICATS.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS (ou PQ) de la génération suivante avant son activation. Présente : une requête sous la génération suivante avant activation_at.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ initial_gen(p,gen_of_fp(cfp(req))) ∨ (∃ act,j. ClientGenerationAdmissionActivated(p,gen_of_fp(cfp(req)),act)@j ∧ j < i ∧ act ≤ τ(i))
```

- Portée : une gateway, un pair, une rotation.
- Trace nominale : Acceptation sous la génération active, puis sous la suivante après activation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E02.
- Réfutation : Une acceptation sous la génération suivante avant activation_at.
- Mutation : La gateway admet la génération suivante dès l'engagement. Attendu : IDE-03-P04 contredite ; IDE-03-E02 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/certificates/state/client_identity.rs:486`). La génération suivante n'est appariée qu'à partir de son activation.

#### IDE-03-P05 : La confiance du client est relue avant la signature du commit, sur l'état courant.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TLA-08.
Contrat : §3.3, §11.2 étape 4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS de l'identité révoquée entre la requête et le commit. Présente : la confirmation signée avant la révocation, présentée après.

```text
∀ p,t,c,gen,m,g,s,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ ∃ l,snap. GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < l ∧ l < i ∧ client_trusted(snap,p,fp,cfp(req))
```

- Portée : une gateway, un pair révoqué entre requête et commit.
- Trace nominale : Lecture de l'état de confiance au commit, confiance du client vérifiée sur cet instantané.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E03.
- Réfutation : Un commit signé sans nouvelle lecture entre la requête et la signature : la confiance du client n'est évaluée qu'à la requête.
- Mutation : La gateway ne relit pas la confiance du client au commit. Attendu : IDE-03-P05 contredite si la révocation tombe entre requête et commit ; IDE-03-E03 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:688`, `crates/heliosd/src/key_negotiation/protocol.rs:700`). La confirmation relit la confiance du client avant le plancher et la signature du commit.

#### IDE-03-P06 : Un commit suppose que l'instantané relu au commit ne retire pas la génération.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §7.3 de ROTATION-CERTIFICATS, §11.2.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé de l'ancienne génération. Présente : la confirmation signée sous l'ancienne génération, présentée après not_after.

```text
∀ p,t,c,gen,m,g,s,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ ∃ l,snap. GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < l ∧ l < i ∧ ¬retired(snap,p,fp,cfp(req))
```

- Portée : une gateway, un pair, une rotation franchie entre requête et commit.
- Trace nominale : Aucune trace : la génération retirée n'obtient pas de commit.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E03.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : La relecture au commit ne vérifie pas le retrait, seulement la révocation. Attendu : IDE-03-P06 contredite ; IDE-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P07 : Un commit suppose que l'instantané relu au commit ne révoque ni l'empreinte TLS ni l'empreinte PQ.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §3.4, §11.2.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS de l'identité révoquée. Présente : la confirmation avant la révocation, présentée après.

```text
∀ p,t,c,gen,m,g,s,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ ∃ l,snap. GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < l ∧ l < i ∧ ¬revoked(fp,snap) ∧ ¬revoked(cfp(req),snap)
```

- Portée : une gateway, une révocation entre requête et commit.
- Trace nominale : Aucune trace : la révocation avant le commit refuse le commit.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E03.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : La relecture au commit ne consulte pas les révocations. Attendu : IDE-03-P07 contredite ; IDE-03-P05 reste établie ; IDE-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P08 : Orion ne bascule sa feuille cliente qu'après la génération engagée côté gateway.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-09, TLA-08.
Contrat : §7.3 de ROTATION-CERTIFICATS.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : l'état d'Orion et celui de la gateway divergent. Présente : bascule sur l'état d'Orion.

```text
∀ pr,gn,act,i. OrionGenerationSwitched(pr,gn,act)@i ∧ client_leaf_switch(pr,gn) ⇒ ∃ ca,j. ClientGenerationCommitted(wgkey(pr),gn,ca)@j ∧ j < i
```

- Portée : un profil, un pair, une rotation.
- Trace nominale : Engagement de la génération par la gateway, puis bascule d'Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E02.
- Réfutation : Une bascule d'Orion sans engagement antérieur de la gateway : Orion bascule à activation_at sans confirmation.
- Mutation : Orion bascule à la date sans attendre l'engagement de la gateway. Attendu : IDE-03-P08 contredite ; IDE-03-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P09 : La feuille TLS présentée par Orion et le certificat PQ de sa requête sont de la même génération.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-09, TLA-08.
Contrat : §3.3, §7.1.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : l'état change pendant la bascule. Présente : sans objet : choix local d'Orion.

```text
∀ s0,t,c0,tgt0,ts0,m,req0,i. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ⇒ gen_of_fp(own_tlsfp(s0)) = gen_of_fp(cfp(req0))
```

- Portée : un profil, un pair, une rotation.
- Trace nominale : Requête de la génération N sur la connexion de la génération N.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : Orion choisit la feuille PQ et la feuille TLS à deux lectures indépendantes. Attendu : IDE-03-P09 contredite pendant la bascule ; IDE-03-P01 reste établie.
- Rust : non_examinée. À établir.

#### IDE-03-P10 : La feuille PQ de la gateway vérifiée par Orion est autorisée par l'état lu pour la tentative.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-02, TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-G-MLDSA, ADV-TRUST. Obtient : ADV-G-MLDSA : une feuille émise par un détenteur de la clé ML-DSA mais absente de l'état ; ADV-TRUST : l'état change. Présente : une réponse signée par cette feuille, sur un canal qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp))
```

- Portée : un profil, une gateway, un renouvellement de la feuille, plusieurs tentatives, plusieurs connexions par tentative.
- Trace nominale : Lecture de l'état, réponse portant une feuille autorisée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01.
- Réfutation : Une réponse acceptée dont la feuille est signée par la CA-PQ mais absente de l'état lu dans la tentative : seule la chaîne est vérifiée, ou l'état vient d'une tentative précédente.
- Mutation : Orion ne vérifie que la chaîne sous la CA-PQ, sans consulter l'autorisation de la feuille. Attendu : IDE-03-P10 contredite ; IDE-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:309`, `crates/orion-core/src/key_negotiation.rs:1204`). Orion calcule ses cibles et ses racines à partir de l'état de confiance du profil. Orion lit l'état une fois par tentative, avant toute connexion (prepare_for_profile_via) ; les connexions de la tentative (course d'adresses, seconde cible après `rejected`) emploient ce même instantané (prepare).

#### IDE-03-P11 : La réponse acceptée porte la feuille PQ que la requête d'Orion visait.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-02, TAM-09.
Contrat : §7.2, §13 étape 7.
Adversaire : ADV-G-MLDSA, ADV-G-TLS. Obtient : ADV-G-MLDSA : une réponse signée sous une autre feuille autorisée ; ADV-G-TLS : la connexion. Présente : la réponse signée par une autre feuille.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ gleaf(resp) = pqfp_of(tgt0)
```

- Portée : un profil, deux feuilles autorisées.
- Trace nominale : Requête visant la feuille f, réponse portant f.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E04.
- Réfutation : Une réponse acceptée portant une autre feuille autorisée que celle visée : Orion accepte toute feuille autorisée.
- Mutation : Orion accepte toute feuille autorisée au lieu de la feuille visée. Attendu : IDE-03-P11 contredite ; IDE-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P12 : La paire (feuille TLS, feuille PQ) employée sur une connexion est autorisée par l'état lu pour sa tentative.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-TRUST, ADV-G-TLS. Obtient : ADV-TRUST : une rotation de l'état entre deux tentatives, ou pendant une tentative ; ADV-G-TLS : la clé de la feuille TLS retirée. Présente : une réponse sous la paire retirée.

```text
∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp))
```

- Portée : un profil, deux paires autorisées, une rotation entre deux tentatives ou pendant une tentative.
- Trace nominale : Paire (TLS, PQ) autorisée dans l'état lu à la vérification.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01.
- Réfutation : Orion accepte une feuille TLS et une feuille PQ que l'état lu dans la tentative n'autorise pas ensemble.
- Mutation : Orion accepte la paire d'une feuille TLS et d'une feuille PQ qu'aucun état de confiance lu n'autorise ensemble. Attendu : IDE-03-P12 contredite ; l'atteignabilité citée reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:385`, `crates/orion-core/src/key_negotiation.rs:1204`). Orion lit l'état une fois par tentative, avant toute connexion (prepare_for_profile_via) ; les connexions de la tentative (course d'adresses, seconde cible après `rejected`) emploient ce même instantané (prepare).

#### IDE-03-P13 : La requête d'Orion vise une feuille PQ appariée, dans l'état lu pour la tentative, à la feuille TLS observée sur la connexion.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : l'état de confiance en chevauchement. Présente : sans objet : requête d'Orion honnête.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0))
```

- Portée : un profil, deux paires autorisées pendant le chevauchement, deux connexions dans une tentative.
- Trace nominale : Requête visant la feuille PQ appariée à la feuille TLS observée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01.
- Réfutation : Une requête qui vise une feuille PQ que l'état lu dans la tentative n'apparie pas à la feuille TLS de cette connexion.
- Mutation : Orion vise toujours la feuille PQ la plus récente, sans considérer la feuille TLS observée. Attendu : IDE-03-P13 contredite pendant le chevauchement ; IDE-03-E04 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:309`, `crates/orion-core/src/key_negotiation.rs:1204`). Orion calcule ses cibles à partir de la feuille TLS observée. Orion lit l'état une fois par tentative, avant toute connexion (prepare_for_profile_via) ; les connexions de la tentative (course d'adresses, seconde cible après `rejected`) emploient ce même instantané (prepare).

#### IDE-03-P14 : Une réponse vérifiée suppose que l'état lu pour la tentative ne retire pas la feuille employée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TLA-08, TAM-09.
Contrat : §4.1 de ROTATION-CERTIFICATS.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : les clés de la feuille retirée. Présente : une réponse sous la feuille retirée.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp))
```

- Portée : un profil, une rotation de la feuille gateway, plusieurs tentatives.
- Trace nominale : Aucune trace : la feuille retirée est refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01.
- Réfutation : Une réponse acceptée sous une feuille que l'état lu dans la tentative donne pour retirée, ou sans lecture dans la tentative.
- Mutation : Orion garde l'état de la tentative précédente et ne relit pas le retrait de la feuille gateway. Attendu : IDE-03-P14 contredite ; IDE-03-E04 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P15 : L'état d'Orion garde au plus une feuille active et une suivante.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07. Lots porteurs : TLA-08.
Contrat : §3.4.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : la mise à jour de l'état. Présente : sans objet : état local.

```text
∀ fam,ep,ls,i. OrionTrustStateUpdated(fam,ep,ls)@i ⇒ n_active(ls) ≤ 1 ∧ n_next(ls) ≤ 1
```

- Portée : un profil, une rotation.
- Trace nominale : Mise à jour qui installe une feuille suivante en gardant l'active.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E04.
- Réfutation : Une mise à jour qui laisse trois feuilles autorisées.
- Mutation : La mise à jour ajoute la feuille suivante sans retirer l'ancienne suivante. Attendu : IDE-03-P15 contredite ; IDE-03-E04 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P16 : Deux débuts de tentative d'Orion ne portent jamais le même identifiant de tentative.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TLA-08, TAM-09.
Contrat : §13 étape 7.
Adversaire : ADV-NET, ADV-TRUST. Obtient : ADV-NET : provoque des échecs, donc des reprises et de nouvelles séquences dont la numérotation recommence ; ADV-TRUST : fait changer l'état de confiance entre deux tentatives. Présente : aucun objet : il compte sur un identifiant réemployé pour faire valoir une lecture ancienne.

```text
∀ pr,r,n,pr2,r2,n2,a,i,j. OrionNegotiationStarted(pr,r,n;a)@i ∧ OrionNegotiationStarted(pr2,r2,n2;a)@j ⇒ i = j ∧ pr = pr2
```

- Portée : un Orion, toutes ses tentatives, tous profils, séquences successives et redémarrages compris.
- Trace nominale : IDE-03-E02 : deux tentatives du même profil, de même raison et de même numéro attempt_no, aux identifiants distincts.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E02.
- Réfutation : Deux OrionNegotiationStarted distincts qui portent le même identifiant : identifiant tiré de attempt_no, qui recommence à chaque séquence, ou compteur remis à zéro par un redémarrage d'Orion. Une lecture de la première tentative satisfait alors à tort IDE-01-P08, P09, IDE-03-P10, P12, P13 et P14 pour une connexion de la seconde (cas REG-R4-reuse).
- Mutation : L'identifiant de tentative est attempt_no. Attendu : IDE-03-P16 contredite ; IDE-03-E02 n'est plus atteinte avec deux identifiants distincts pour un même numéro, ce qui signale la mutation.
- Rust : non_examinée. Le code d'Orion n'a pas d'identifiant de tentative : une tentative est un appel de prepare_for_profile_via. L'identifiant est un observable du modèle et de l'instrumentation.

#### IDE-03-E01 : Une négociation nominale sous une génération cliente et une feuille gateway uniques.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §3.3, §3.4, §7.1.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,fp,sd,gn,fl,ka,re,gfp,a,to,resp,snap,i,k,j,l,u,v,x,y. honnete(p) ∧ RequestSent(s,t;c,tgt,ts,m,req)@u ∧ PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ ChannelAuthenticatedAtOrion(s,gfp,a)@v ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@x ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ GatewayTrustStateRead(s,pt_commit,snap)@l ∧ CommitSigned(p,t,c,gn,m;g)@y ∧ j < i ∧ u < i ∧ i < x ∧ x < l ∧ l < y
```

- Portée : un profil, une gateway, un pair.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E02 : Un chevauchement : deux acceptations de générations différentes autour de l'activation, puis bascule d'Orion ; deux tentatives du profil, de même raison et de même numéro, portent deux identifiants distincts.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §4.1 de ROTATION-CERTIFICATS.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : la clé TLS de chaque génération. Présente : requêtes sous N puis N+1 autour de l'activation.

```text
∃ g,p,s,s2,c,c2,t,t2,m,tgt,tgt2,ts,ts2,req,req2,fp,fp2,sd,sd2,gn,gn2,fl,ka,re,act,ca,act2,pr,r0,n0,a1,a2,y1,y2,i,i2,a,z,q,j,k,k2. honnete(p) ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ ClientGenerationCommitted(p,gn2,ca)@z ∧ ClientGenerationAdmissionActivated(p,gn2,act)@a ∧ OrionGenerationSwitched(pr,gn2,act2)@q ∧ ChannelAuthenticatedAtGateway(s2,fp2,sd2)@k2 ∧ RequestAccepted(g,p,s2,c2,t2,m;tgt2,ts2,req2)@i2 ∧ wgkey(pr) = p ∧ gn ≠ gn2 ∧ z < a ∧ i < a ∧ a < i2 ∧ z < q ∧ OrionNegotiationStarted(pr,r0,n0;a1)@y1 ∧ OrionNegotiationStarted(pr,r0,n0;a2)@y2 ∧ a1 ≠ a2
```

- Portée : une gateway, un pair, deux générations.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. ClientGenerationCommitted(p1,2,c1000) ; 37. ClientGenerationAdmissionActivated(p1,2,1) ; 38. OrionGenerationSwitched(pr1,2,a1) ; 39. OrionTrustStateUpdated(gateway,1,ls1) ; 40. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 41. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 42. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 43. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 44. TlsFingerprintResolved(s4,f2,p1) ; 45. ChannelAuthenticatedAtGateway(s4,f2,client) ; 46. ChallengeRequested(s4) ; 47. ChallengeIssued(g1,s4,c4,b1,p1) ; 48. ChallengeVerifiedByOrion(s4,c4,accepted) ; 49. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 50. RequestReceived(s4,t4;r4) ; 51. GatewayTrustStateRead(s4,pt_request,gq4) ; 52. ChallengeConsumed(s4,c4,t4) ; 53. RequestChecksPassed(s4,t4,ranks_1_12) ; 54. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 55. SlotReserved(p1,t4,3,4,none,ml_kem) ; 56. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 57. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 58. OrionInstallCallIssued(t4,cid4) ; 59. OrionProfileInstalled(t4,cid4,false) ; 60. OrionPoseReferenceTaken(t4,never,v0) ; 61. HandshakeStarted(orion,g1,orion,4) ; 62. HandshakeCompleted(orion,g1,4) ; 63. HandshakeReadByOrion(t4,h4,ri4) ; 64. OrionHandshakeProofEvaluated(t4,accepted) ; 65. ConfirmationSent(t4,c4) ; 66. ConfirmationReceived(s4,t4) ; 67. ConfirmationAccepted(p1,t4,c4,4) ; 68. GatewayTrustStateRead(s4,pt_commit,gk4) ; 69. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 70. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 71. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 72. OrionDeclaredUp(t4)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E03 : Une révocation et un retrait tombent entre la requête et le commit ; la confirmation est reçue et aucun commit n'est signé.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §3.4, §11.2.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : la clé de l'identité révoquée. Présente : la confirmation après la révocation, sur la connexion déjà authentifiée.

```text
∃ g,p,s,c,t,m,tgt,ts,req,fp,sd,e,x,snap,i,j,k,r,l. honnete(p) ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ TrustRevocationDecided(fp,e,x)@j ∧ ConfirmationReceived(s,t)@r ∧ GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < i ∧ i < j ∧ j < r ∧ r < l ∧ revoked(fp,snap) ∧ ¬(∃ y,c9,gn0,m0,g9. CommitSigned(p,t,c9,gn0,m0;g9)@y)
```

- Portée : une gateway, un pair, une révocation entre requête et commit.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s2) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s2;a_s2) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G1,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. GatewayTrustStateRead(s2,pt_request,gq2) ; 15. ChallengeConsumed(s2,c2,t2) ; 16. RequestChecksPassed(s2,t2,ranks_1_12) ; 17. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) ; 18. SlotReserved(p1,t2,1,2,none,ml_kem) ; 19. ResponseSigned(t2,ml_kem,30,86400;g1,c2,x2) ; 20. ResponseVerifiedByOrion(t2,accepted,30;s2,c2,g1,x2) ; 21. OrionInstallCallIssued(t2,cid2) ; 22. OrionProfileInstalled(t2,cid2,false) ; 23. OrionPoseReferenceTaken(t2,never,v0) ; 24. HandshakeStarted(orion,g1,orion,2) ; 25. HandshakeCompleted(orion,g1,2) ; 26. HandshakeReadByOrion(t2,h2,ri2) ; 27. OrionHandshakeProofEvaluated(t2,accepted) ; 28. ConfirmationSent(t2,c2) ; 29. ConfirmationReceived(s2,t2) ; 30. ConfirmationAccepted(p1,t2,c2,2) ; 31. GatewayTrustStateRead(s2,pt_commit,gk2) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s2)) ; 33. CommitSigned(p1,t2,c2,2,ml_kem;g1) ; 34. CommitVerifiedByOrion(t2,accepted;s2,c2,g1) ; 35. OrionDeclaredUp(t2) ; 36. OrionNegotiationStarted(pr1,connect,2;a_s1) ; 37. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 38. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 39. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 40. TlsFingerprintResolved(s1,f1,p1) ; 41. ChannelAuthenticatedAtGateway(s1,f1,client) ; 42. ChallengeRequested(s1) ; 43. ChallengeIssued(g1,s1,c1,b1,p1) ; 44. ChallengeVerifiedByOrion(s1,c1,accepted) ; 45. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 46. RequestReceived(s1,t1;r1) ; 47. GatewayTrustStateRead(s1,pt_request,gq1) ; 48. ChallengeConsumed(s1,c1,t1) ; 49. RequestChecksPassed(s1,t1,ranks_1_12) ; 50. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 51. SlotReserved(p1,t1,0,1,none,ml_kem) ; 52. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 53. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 54. OrionInstallCallIssued(t1,cid1) ; 55. OrionProfileInstalled(t1,cid1,false) ; 56. OrionPoseReferenceTaken(t1,never,v0) ; 57. HandshakeStarted(orion,g1,orion,1) ; 58. HandshakeCompleted(orion,g1,1) ; 59. HandshakeReadByOrion(t1,h1,ri1) ; 60. OrionHandshakeProofEvaluated(t1,accepted) ; 61. ConfirmationSent(t1,c1) ; 62. TrustRevocationDecided(f1,1,0) ; 63. ConfirmationReceived(s1,t1) ; 64. GatewayTrustStateRead(s1,pt_commit,gk1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E04 : Rotation de la feuille PQ de la gateway : dans une même tentative, sur un seul instantané, Orion vise une paire, est refusé, ouvre une seconde connexion, vise l'autre paire et est accepté ; l'état est mis à jour ensuite.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-TRUST : l'état de confiance en chevauchement. Présente : sans objet : parcours d'Orion honnête.

```text
∃ s0,s1,t,t2,c0,c2,tgt1,tgt2,ts0,ts2,m,req1,req2,code,why,to,c,g,resp,fam,ep,ls,na,gen1,r,n,sn,gfp,a1,a2,o,v,d0,d1,i,l,u,w,x,y. honnete(p1_of(prof(s0))) ∧ ChannelAuthenticatedAtOrion(s0,gfp,a1)@d0 ∧ RequestSent(s0,t;c0,tgt1,ts0,m,req1)@i ∧ RequestRejected(s0,target,code,why)@l ∧ ChannelAuthenticatedAtOrion(s1,gfp,a2)@d1 ∧ RequestSent(s1,t2;c2,tgt2,ts2,m,req2)@u ∧ ResponseVerifiedByOrion(t2,accepted,to;s1,c,g,resp)@w ∧ OrionNegotiationStarted(prof(s0),r,n;att(s0))@o ∧ OrionTrustStateRead(prof(s0),pt_conn,sn;att(s0))@v ∧ TrustGenerationRetired(gateway,gen1,na)@x ∧ OrionTrustStateUpdated(fam,ep,ls)@y ∧ att(s0) = att(s1) ∧ s0 ≠ s1 ∧ tgt1 ≠ tgt2 ∧ o < v ∧ v < d0 ∧ d0 < i ∧ i < l ∧ l < d1 ∧ d1 < u ∧ u < w ∧ w < y ∧ ¬(∃ pt2,sn2,z. OrionTrustStateRead(prof(s0),pt2,sn2;att(s0))@z ∧ z ≠ v) ∧ ¬(∃ fam2,ep2,ls2,y2. OrionTrustStateUpdated(fam2,ep2,ls2)@y2 ∧ y2 < w)
```

- Portée : un profil, une tentative, deux connexions, une gateway en cours de rotation de feuille PQ.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E05 : La révocation précède la requête, qui est refusée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §3.4, §11.2.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : la clé de l'identité révoquée. Présente : la confirmation après la révocation, sur la connexion déjà authentifiée.

```text
∃ s,t,req,fp,e,x,snap,code,why,j,k,r,l. TrustRevocationDecided(fp,e,x)@j ∧ RequestReceived(s,t;req)@r ∧ GatewayTrustStateRead(s,pt_request,snap)@k ∧ RequestRejected(s,fingerprint,code,why)@l ∧ j < r ∧ r < k ∧ k < l ∧ revoked(fp,snap) ∧ ¬(∃ g,p,c,m,tgt,ts,n. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@n)
```

- Portée : une gateway, un pair, une révocation entre requête et commit.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s2) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s2;a_s2) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G1,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. GatewayTrustStateRead(s2,pt_request,gq2) ; 15. ChallengeConsumed(s2,c2,t2) ; 16. RequestChecksPassed(s2,t2,ranks_1_12) ; 17. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) ; 18. SlotReserved(p1,t2,1,2,none,ml_kem) ; 19. ResponseSigned(t2,ml_kem,30,86400;g1,c2,x2) ; 20. ResponseVerifiedByOrion(t2,accepted,30;s2,c2,g1,x2) ; 21. OrionInstallCallIssued(t2,cid2) ; 22. OrionProfileInstalled(t2,cid2,false) ; 23. OrionPoseReferenceTaken(t2,never,v0) ; 24. HandshakeStarted(orion,g1,orion,2) ; 25. HandshakeCompleted(orion,g1,2) ; 26. HandshakeReadByOrion(t2,h2,ri2) ; 27. OrionHandshakeProofEvaluated(t2,accepted) ; 28. ConfirmationSent(t2,c2) ; 29. ConfirmationReceived(s2,t2) ; 30. ConfirmationAccepted(p1,t2,c2,2) ; 31. GatewayTrustStateRead(s2,pt_commit,gk2) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s2)) ; 33. CommitSigned(p1,t2,c2,2,ml_kem;g1) ; 34. CommitVerifiedByOrion(t2,accepted;s2,c2,g1) ; 35. OrionDeclaredUp(t2) ; 36. OrionNegotiationStarted(pr1,connect,2;a_s1) ; 37. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 38. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 39. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 40. TlsFingerprintResolved(s1,f1,p1) ; 41. ChannelAuthenticatedAtGateway(s1,f1,client) ; 42. ChallengeRequested(s1) ; 43. ChallengeIssued(g1,s1,c1,b1,p1) ; 44. ChallengeVerifiedByOrion(s1,c1,accepted) ; 45. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 46. TrustRevocationDecided(f1,1,0) ; 47. RequestReceived(s1,t1;r1) ; 48. GatewayTrustStateRead(s1,pt_request,gq1) ; 49. RequestRejected(s1,fingerprint,none,revoked)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. À établir.

### IDE-04

#### IDE-04-P01 : Un certificat PQ vérifié porte la version 2.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ version(cert) = 2
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Certificat de version 2 vérifié.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de version 1 ou 3 vérifié.
- Mutation : La vérification retire le test de version. Attendu : IDE-04-P01 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:78`). verify refuse une version différente de PQ_CERTIFICATE_VERSION.

#### IDE-04-P02 : Un certificat PQ vérifié porte le rôle attendu par sa position.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ role(cert) = rl
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Certificat client dans la requête, gateway dans la réponse.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de rôle gateway présenté comme client, ou l'inverse.
- Mutation : La vérification ne compare pas le rôle. Attendu : IDE-04-P02 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:82`). verify compare le rôle à celui attendu.

#### IDE-04-P03 : Un certificat PQ vérifié porte une série de 16 octets non nulle.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ len(serial(cert)) = 16 ∧ serial(cert) ≠ zero16
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Série de 16 octets non nulle.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de série nulle vérifié.
- Mutation : La vérification n'écarte pas la série nulle. Attendu : IDE-04-P03 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:79`). verify refuse une série dont tous les octets sont nuls ; la longueur est fixée par le type.

#### IDE-04-P04 : Un certificat PQ vérifié est signé par une CA-PQ en vigueur, jamais auto-signé pour une leaf gateway.

Natures : Authentification, Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ sig_ok(cert,ca_pq_in_force(now)) ∧ (rl = gateway ⇒ issuer(cert) ≠ subject(cert))
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Signature de la CA-PQ en vigueur ; leaf gateway distincte de son émetteur.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01, IDE-04-E02.
- Réfutation : Un certificat signé par une autre clé, ou une leaf gateway auto-signée, vérifié.
- Mutation : La vérification accepte tout certificat dont la signature se vérifie sous sa propre clé. Attendu : IDE-04-P04 contredite ; IDE-04-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-04-P05 : Un certificat PQ vérifié est lié à l'identité de sa position : clé WireGuard et sujet.

Natures : Authentification, Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ (rl = client ⇒ wgkey(cert) = expected_wg(ctx) ∧ admitted_pq(ctx,fpr(cert))) ∧ (rl = gateway ⇒ subject(cert) = expected_name(ctx) ∧ wgkey(cert) = expected_wg(ctx))
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Certificat client lié à la clé de la requête, certificat gateway lié au nom et à la clé du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat lié à une autre clé WireGuard ou à un autre nom, vérifié.
- Mutation : La vérification ne compare pas la clé WireGuard du certificat à celle de la requête. Attendu : IDE-04-P05 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:83`, `crates/aether/src/key_negotiation/messages.rs:84`). verify compare le sujet attendu et la clé WireGuard attendue.

#### IDE-04-P06 : La fenêtre d'un certificat PQ vérifié est bien formée : début avant fin et durée d'au plus 825 jours.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ not_before(cert) ≤ not_after(cert) ∧ not_after(cert) - not_before(cert) ≤ 825 jours
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Fenêtre de moins de 825 jours.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de 900 jours vérifié.
- Mutation : La vérification ne contrôle pas la durée maximale. Attendu : IDE-04-P06 contredite ; IDE-04-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-04-P07 : Un certificat PQ vérifié est valide à l'instant de la vérification.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ not_before(cert) ≤ now ∧ now ≤ not_after(cert)
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Instant dans la fenêtre.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat expiré ou pas encore valide vérifié.
- Mutation : La vérification n'utilise pas l'instant courant. Attendu : IDE-04-P07 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:85`, `crates/aether/src/key_negotiation/messages.rs:86`). verify compare l'instant courant aux deux bornes, inclusives.

#### IDE-04-P08 : La clé ML-DSA d'un certificat PQ vérifié a la longueur et la forme FIPS 204.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4, §4.2.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ len(mldsa_pk(cert)) = 2592 ∧ fips204_pk_ok(mldsa_pk(cert)) ∧ len(wgkey(cert)) = 32
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Clé de 2592 octets de forme valide.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat vérifié avec une clé tronquée ou mal formée.
- Mutation : La vérification ne décode pas la clé du sujet. Attendu : IDE-04-P08 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:97`). verify décode la clé du sujet en longueur exacte puis la construit.

#### IDE-04-P09 : Le certificat PQ n'a qu'une empreinte canonique, SHA-256 des octets signés suivis de la signature préfixée par sa longueur.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §8.1.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ cert,rl,ctx,now. cert_accepted(cert,rl,ctx,now) ⇒ fpr(cert) = sha256(signed_bytes(cert) ++ u32(len(sig(cert))) ++ sig(cert))
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Empreinte comparée égale à l'empreinte canonique.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Une comparaison faite sur une autre représentation (serde_json, texte en majuscules).
- Mutation : La vérification compare l'empreinte de la forme JSON sérialisée. Attendu : IDE-04-P09 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:146`, `crates/aether/src/key_negotiation/messages.rs:153`). fingerprint hache les octets signés puis la signature préfixée de sa longueur ; une seule représentation.

#### IDE-04-P10 : Un commit suppose que les contrôles du certificat ont réussi sur l'instantané et l'horloge lus au commit.

Natures : Fonctions, Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-07. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4, §11.2.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat dont la fenêtre se termine entre requête et commit. Présente : la confirmation signée avant l'expiration, présentée après.

```text
∀ p,t,c,gen,m,g,s,tgt,ts,req,i,k. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ⇒ ∃ snap,j,w,l. GatewayTrustStateRead(s,pt_commit,snap)@j ∧ k < j ∧ j < i ∧ ClockRead(gateway,wall,w,commit_validity(s))@l ∧ k < l ∧ l < i ∧ cert_checks_ok(cert_of(req),w,snap,p,cfp(req))
```

- Portée : une gateway, un certificat qui expire entre requête et commit.
- Trace nominale : Certificat valide à la requête et au commit.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Une trace où l'instantané ou l'observation lus portent le contraire et l'événement a tout de même lieu.
- Mutation : Le commit ne refait pas les vérifications de certificat. Attendu : IDE-04-P10 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:688`). Le commit revérifie les certificats sous la confiance courante (client_trust_holds).

#### IDE-04-P11 : Une requête acceptée ne l'est que sous une empreinte PQ admise, quelle que soit la signature de l'émetteur.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-06. Lots porteurs : TAM-02.
Contrat : §3.3, §3.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS d'un pair admis ; ADV-CA-PQ (profil du registre, hors noyau) : la clé de la CA-PQ pour forger un certificat portant la clé WireGuard du pair avec la clé ML-DSA de l'adversaire. Présente : une requête signée avec la clé ML-DSA de l'adversaire et le certificat forgé, sur la connexion du pair.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ (∃ f,gn,fl,ka,re,j. PeerAdmitted(p,f,cfp(req),gn,fl,ka,re)@j ∧ j < i) ∨ (∃ gn,ca,j. ClientGenerationCommitted(p,gn,ca)@j ∧ j < i ∧ pqfp_gen(p,gn) = cfp(req))
```

- Portée : une gateway, un client, une CA-PQ divulguée.
- Trace nominale : Requête portant une empreinte admise pour p.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E03, IDE-04-E01.
- Réfutation : Une requête acceptée portant une empreinte non admise, présentée avec un certificat forgé sous la clé divulguée de la CA-PQ.
- Mutation : La gateway accepte tout certificat PQ dont la chaîne est valable sous la CA-PQ sans comparer l'empreinte au pair admis. Attendu : IDE-04-P11 contredite par un certificat forgé ; IDE-04-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-04-E01 : Un certificat PQ client puis un certificat PQ gateway sont vérifiés et le commit est signé.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET, ADV-C-TLS. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,to,resp,gen,f,gn,fl,ka,re,a,b,d,e. honnete(p) ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@b ∧ PeerAdmitted(p,f,cfp(req),gn,fl,ka,re)@a ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@e ∧ CommitSigned(p,t,c,gen,m;g)@d ∧ a < b ∧ b < e ∧ e < d
```

- Portée : une gateway, un client.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-04-E02 : Une leaf gateway auto-signée est refusée par Orion.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-07. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET, ADV-C-TLS. Obtient : ADV-NET : substitue la leaf dans la réponse copiée. Présente : dans la réponse.

```text
∃ t,md,cto,life,to,s0,c,g,resp,a,x. honnete(p1_of(prof(s0))) ∧ ResponseSigned(t,md,cto,life;g,c,resp)@a ∧ ResponseVerifiedByOrion(t,refused,to;s0,c,g,resp)@x ∧ a < x ∧ issuer(gcert_of(resp)) = subject(gcert_of(resp))
```

- Portée : un profil avec domaine de confiance.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,refused,30;s1,c1,g1,x1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-04-E03 : Un certificat PQ forgé sous une CA-PQ divulguée est présenté sur la connexion d'un pair et refusé faute d'empreinte admise.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-06. Lots porteurs : TAM-02.
Contrat : §3.4.
Adversaire : ADV-C-TLS. Obtient : ADV-CA-PQ (registre, hors noyau) : la clé de la CA-PQ, avec laquelle le certificat présenté est forgé. Présente : sur la connexion du pair.

```text
∃ s,t,req,code,why,r,l,d,gen0,scope,x,ph. SecretDisclosed(ca_pq,issuer,gen0,scope,x,ph)@d ∧ RequestReceived(s,t;req)@r ∧ RequestRejected(s,fingerprint,code,why)@l ∧ d < r ∧ r < l ∧ forged_with(cert_of(req),gen0) ∧ ¬admitted_fp(cfp(req))
```

- Portée : une gateway, un client admis, une CA-PQ divulguée.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,9;a_s30) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s30;a_s30) ; 5. ChannelAuthenticatedAtOrion(s30,gl1,pin) ; 6. GatewayTrustStateRead(s30,pt_conn,gc_s30) ; 7. TlsFingerprintResolved(s30,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s30,f1,client) ; 9. SecretDisclosed(ca_pq,issuer,gen0,domain,1,pre) ; 10. ChallengeIssued(g1,s30,c30,b1,p1) ; 11. RequestReceived(s30,t30;r30) ; 12. RequestRejected(s30,fingerprint,none,not_admitted)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FIL-01

#### FIL-01-P01 : Une trame acceptée tient en 65 536 octets au plus.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ size(w) ≤ 65536
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Trame de 65 536 octets.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée de plus de 65 536 octets.
- Mutation : Le décodeur lit la longueur annoncée sans la plafonner. Attendu : FIL-01-P01 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P02 : Une trame acceptée porte exactement les champs autorisés pour son type et son mode.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ keys(w) = allowed_keys(kind(w),mode_of(w))
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Trame aux champs exacts.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec un champ inconnu ou un champ requis absent.
- Mutation : Le décodeur ignore les champs inconnus. Attendu : FIL-01-P02 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P03 : Chaque chaîne d'une trame acceptée est sous sa représentation canonique.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ canonical_repr(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Trame aux chaînes canoniques.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec un base64 sans remplissage ou un hexadécimal en majuscules.
- Mutation : Le décodeur accepte les deux formes. Attendu : FIL-01-P03 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P04 : Les longueurs décodées d'une trame acceptée sont celles du protocole.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ decoded_len_ok(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Longueurs exactes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec un challenge de 31 octets ou une clé ML-KEM de 1567.
- Mutation : Le décodeur ne contrôle que la longueur du texte. Attendu : FIL-01-P04 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P05 : Les entrées cryptographiques d'une trame décodée ont les longueurs et les formes attendues.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §13 étape 4 rang 2.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ crypto_shape_ok(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Clé ML-KEM et signature ML-DSA aux longueurs et formes attendues.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée dont une entrée cryptographique n'a pas la longueur ou la forme de représentation attendue.
- Mutation : Le décodeur saute le contrôle de longueur de la clé d'encapsulation. Attendu : FIL-01-P05 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P06 : Une trame acceptée porte la version 5 et un mode connu.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ version(w) = 5 ∧ (has_mode(w) ⇒ mode_of(w) ∈ modes_v5)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Version 5, mode ml_kem.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame de version 4 ou de mode classic acceptée.
- Mutation : Le décodeur accepte les versions précédentes pour un profil migré. Attendu : FIL-01-P06 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P07 : Un identifiant ou un horodatage acceptés ne sont pas nuls.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ nonzero_ids(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Identifiants non nuls.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec une transaction toute à zéro.
- Mutation : Le décodeur accepte l'identifiant nul. Attendu : FIL-01-P07 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P08 : Un nom de serveur accepté est canonique.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. decoded(w) ⇒ (has_name(w) ⇒ canonical_name(name(w)))
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Nom canonique.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Un nom accepté avec majuscule ou point final.
- Mutation : Le décodeur normalise le nom au lieu de le refuser. Attendu : FIL-01-P08 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P10 : Une signature ML-DSA-87 n'est vérifiée qu'après les contrôles d'entrée FIPS 204.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.2, §13 étape 4 rangs 8 et 9.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. mldsa_verified(w) ⇒ mldsa_inputs_ok(w)
```

- Portée : toute entrée consommée par la primitive, côté gateway comme côté Orion pour ML-DSA.
- Trace nominale : Clé et signature ML-DSA-87 contrôlées puis vérifiées.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une vérification exécutée sur une clé ou une signature qui échoue au contrôle FIPS 204.
- Mutation : La vérification est appelée sans le contrôle d'entrée. Attendu : FIL-01-P10 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P11 : Une encapsulation n'emploie qu'une clé qui a passé les contrôles d'entrée FIPS 203.

Natures : Fonctions, Audit. Modes : ml_kem. Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.2, §13 étape 4 rang 14.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ w. encapsulated(w) ⇒ kem_input_ok(w)
```

- Portée : gateway, encapsulation : toute trame dont la clé d'encapsulation est employée.
- Trace nominale : Clé d'encapsulation contrôlée puis employée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une encapsulation vers une clé qui échoue au contrôle du module.
- Mutation : La gateway encapsule sans le contrôle du module. Attendu : FIL-01-P11 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P12 : Une décapsulation n'emploie qu'une clé et un chiffré validés selon FIPS 203.

Natures : Fonctions, Audit. Modes : ml_kem. Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.2, §9.2.
Adversaire : ADV-NET, ADV-GW-ALT. Obtient : ADV-NET : une trame modifiée ; ADV-GW-ALT : une réponse qu'elle compose avec ses propres clés. Présente : ADV-NET : sur le réseau vers Orion ; ADV-GW-ALT : comme gateway distincte sous la même CA, qui reçoit, relaie ou rejoue.

```text
∀ w. decapsulated(w) ⇒ decaps_input_ok(w)
```

- Portée : Orion, décapsulation : toute trame dont le chiffré est employé.
- Trace nominale : Clé de décapsulation et chiffré contrôlés puis employés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une décapsulation avec une clé ou un chiffré qui échoue au contrôle FIPS 203.
- Mutation : Orion décapsule sans contrôler le chiffré. Attendu : FIL-01-P12 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-E01 : Une requête valide est reçue, contrôlée, acceptée et réserve le slot ; les quatre autres types de trame sont acceptés.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1, §13.
Adversaire : ADV-NET, ADV-PEER, ADV-GW-ALT. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,to,resp,gen,gb,ga,prev,r,j,a,b,d,e,f,i. honnete(p) ∧ ChallengeVerifiedByOrion(s,c,accepted)@f ∧ RequestReceived(s,t;req)@r ∧ RequestChecksPassed(s,t,ranks_1_12)@j ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ SlotReserved(p,t,gb,ga,prev,m)@i ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@b ∧ ConfirmationAccepted(p,t,c,gen)@d ∧ CommitVerifiedByOrion(t,accepted;s,c,g)@e ∧ f < r ∧ r < j ∧ j < a ∧ a < i ∧ i < b ∧ b < d ∧ d < e
```

- Portée : une gateway, un client.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-01-E02 : Une requête mal formée est rejetée au rang form avant toute réservation de slot.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01, RUST-05.
Contrat : §13.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-PEER : sa requête mal formée. Présente : sur sa propre connexion.

```text
∃ s,t,req,code,why,r,l. RequestReceived(s,t;req)@r ∧ RequestRejected(s,forms,code,why)@l ∧ r < l ∧ malformed(req) ∧ ¬(∃ p,gb,ga,prev,m,k. SlotReserved(p,t,gb,ga,prev,m)@k)
```

- Portée : une gateway, une requête mal formée.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. OrionNegotiationStarted(pr1,connect,2;a_s40) ; 37. OrionTrustStateRead(pr1,pt_conn,on_s40;a_s40) ; 38. ChannelAuthenticatedAtOrion(s40,gl1,pin) ; 39. GatewayTrustStateRead(s40,pt_conn,gc_s40) ; 40. TlsFingerprintResolved(s40,f1,p1) ; 41. ChannelAuthenticatedAtGateway(s40,f1,client) ; 42. ChallengeIssued(g1,s40,c40,b1,p1) ; 43. RequestReceived(s40,t40;r40) ; 44. RequestRejected(s40,forms,none,bad_form)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FIL-02

#### FIL-02-P01 : Chaque type d'objet vérifié l'est sous son seul contexte ML-DSA et son seul préfixe de domaine.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ k,x. wf_object(k,x) ⇒ sigctx(k,x) = dom(k) ∧ sigprefix(k,x) = dom(k)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Chaque objet vérifié sous le domaine de son type.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Un objet vérifié sous le domaine d'un autre type, ou sans préfixe de domaine dans le message.
- Mutation : La vérification de la confirmation emploie le contexte du commit. Attendu : FIL-02-P01 contredite ; FIL-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/mod.rs:57`). Les domaines sont des constantes distinctes par type.

#### FIL-02-P02 : Les octets signés de la confirmation et du commit d'un même couple (transaction, challenge) diffèrent.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-09. Lots porteurs : RUST-01.
Contrat : §8.4.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie la confirmation signée par Orion ; ADV-PEER : sa propre confirmation. Présente : comme commit vers Orion (relais de la connexion hors profil : exigerait les deux clés TLS).

```text
∀ t,c. sigbytes(k_confirmation,conf(t,c)) ≠ sigbytes(k_commit,commit(t,c))
```

- Portée : une confirmation et un commit pour (t,c).
- Trace nominale : Octets distincts : domaines distincts.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Une confirmation signée dont la signature se vérifie comme commit : domaines égaux ou préfixe commun sans séparateur.
- Mutation : La confirmation et le commit emploient la même chaîne de domaine. Attendu : FIL-02-P02 contredite ; FIL-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/authentication.rs:124`). Confirmation et commit ont deux domaines distincts, composés par la même fonction.

#### FIL-02-P03 : La version fait partie des octets signés de chaque type : deux versions donnent deux messages.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ k,x,v. wf_object(k,x) ∧ v ≠ version(x) ⇒ sigbytes(k,with_version(x,v)) ≠ sigbytes(k,x)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Octets dépendant de la version.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux versions d'un même objet dont les octets signés sont égaux.
- Mutation : Le champ de version est retiré des octets signés. Attendu : FIL-02-P03 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P04 : L'encodage signé de la requête est injectif.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8 et §8.2.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_request(x) ∧ wf_request(y) ∧ x ≠ y ⇒ sigbytes(k_request,x) ≠ sigbytes(k_request,y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Deux requêtes distinctes, deux suites d'octets distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux requêtes bien formées distinctes aux mêmes octets : deux serveurs de noms dont la concaténation coïncide, ou un champ optionnel absent confondu avec une valeur vide.
- Mutation : L'encodage retire la longueur du nom de serveur. Attendu : FIL-02-P04 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P05 : L'encodage signé de la réponse est injectif.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8 et §8.3.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_response(x) ∧ wf_response(y) ∧ x ≠ y ⇒ sigbytes(k_response,x) ≠ sigbytes(k_response,y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Deux réponses distinctes, deux suites d'octets distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux réponses bien formées distinctes aux mêmes octets : ciphertext absent confondu avec un ciphertext de longueur nulle, ou délai confondu avec la durée de vie.
- Mutation : L'encodage retire le préfixe d'option du ciphertext. Attendu : FIL-02-P05 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P06 : L'encodage signé du certificat PQ est injectif et son empreinte aussi.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8 et §8.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_cert(x) ∧ wf_cert(y) ∧ role(x) = client ∧ role(y) = client ∧ x ≠ y ⇒ sigbytes(k_cert,x) ≠ sigbytes(k_cert,y) ∧ fpr(x) ≠ fpr(y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Deux certificats distincts, deux empreintes distinctes (sous HYP-12).
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux certificats distincts aux mêmes octets signés, ou à la même empreinte hors collision.
- Mutation : L'encodage du certificat omet le rôle. Attendu : FIL-02-P06 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P07 : Aucune chaîne de domaine n'est préfixe d'une autre.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET. Obtient : sans objet : constantes du protocole. Présente : sans objet : constantes du protocole.

```text
∀ k,k2. signed_kind(k) ∧ signed_kind(k2) ∧ k ≠ k2 ⇒ ¬prefix(dom(k),dom(k2))
```

- Portée : tous les domaines du §8.
- Trace nominale : Domaines pq-certificate-v2, pq-request-v5, pq-response-v5, pq-confirmation-v5, pq-commit-v5, pq-in-tunnel-release-v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux types dont un domaine est préfixe de l'autre, par exemple un pq-commit-v5 et un pq-commit-v5-bis.
- Mutation : Un type ajouté dont le domaine étend celui du commit. Attendu : FIL-02-P07 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-E01 : Les quatre types d'objet sont vérifiés dans une négociation nominale.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,to,resp,gen,a,b,d,e. honnete(p) ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@b ∧ ConfirmationAccepted(p,t,c,gen)@d ∧ CommitVerifiedByOrion(t,accepted;s,c,g)@e ∧ a < b ∧ b < d ∧ d < e
```

- Portée : une gateway, un client.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-02-P08 : Deux objets « confirmation » différents ont des octets signés différents.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.2.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_confirmation(x) ∧ wf_confirmation(y) ∧ x ≠ y ⇒ sigbytes(k_confirmation,x) ≠ sigbytes(k_confirmation,y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux champs adjacents de l'objet confirmation sont concaténés sans frontière.
- Mutation : Deux champs adjacents de l'objet confirmation sont concaténés sans frontière. Attendu : FIL-02-P08 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P09 : Deux objets « commit » différents ont des octets signés différents.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.3.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_commit(x) ∧ wf_commit(y) ∧ x ≠ y ⇒ sigbytes(k_commit,x) ≠ sigbytes(k_commit,y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux champs adjacents de l'objet commit sont concaténés sans frontière.
- Mutation : Deux champs adjacents de l'objet commit sont concaténés sans frontière. Attendu : FIL-02-P09 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P10 : Deux objets « libération dans le tunnel » différents ont des octets signés différents.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8 et §8.4.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_release(x) ∧ wf_release(y) ∧ x ≠ y ⇒ sigbytes(k_release,x) ≠ sigbytes(k_release,y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux champs adjacents de l'objet libération dans le tunnel sont concaténés sans frontière.
- Mutation : Deux champs adjacents de l'objet libération dans le tunnel sont concaténés sans frontière. Attendu : FIL-02-P10 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P11 : Deux objets « certificat PQ gateway » différents ont des octets signés différents.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8 et §8.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ x,y. wf_cert(x) ∧ wf_cert(y) ∧ role(x) = gateway ∧ role(y) = gateway ∧ x ≠ y ⇒ sigbytes(k_cert,x) ≠ sigbytes(k_cert,y) ∧ fpr(x) ≠ fpr(y)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux champs adjacents de l'objet certificat PQ gateway sont concaténés sans frontière.
- Mutation : Deux champs adjacents de l'objet certificat PQ gateway sont concaténés sans frontière. Attendu : FIL-02-P11 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

### FIL-03

#### FIL-03-P01 : Orion n'accepte aucune réponse dont le délai de confirmation sort de [1, 45] secondes, signée ou non.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, TIM-02, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer un délai interdit ; ADV-GW-ALT : une gateway dont le comportement diffère. Présente : une réponse correctement signée sur la connexion d'une gateway qu'il termine seulement avec la clé TLS (hors profil) ou, pour ADV-GW-ALT, honnêtement.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ 1 ≤ cto_signed(resp) ∧ cto_signed(resp) ≤ 45 ∧ to = cto_signed(resp)
```

- Portée : un profil, une gateway signant un délai de 0 ou 46.
- Trace nominale : Délai de 30 secondes accepté.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E02.
- Réfutation : Orion borne à 45 le délai signé au lieu de refuser la réponse : la valeur signée hors bornes est acceptée.
- Mutation : Orion borne à 45 le délai signé au lieu de refuser la réponse : la valeur signée hors bornes est acceptée. Attendu : FIL-03-P01 contredite ; l'atteignabilité citée reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:632`). La validation de la réponse refuse un délai hors bornes.

#### FIL-03-P02 : Orion n'accepte que la durée de PSK du mode : 86 400 s en ml_kem, 0 en static_psk.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une durée incompatible ; ADV-GW-ALT : une gateway dont le comportement diffère. Présente : une réponse correctement signée.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ (selmode(resp) = ml_kem ⇒ life(resp) = 86400) ∧ (selmode(resp) = static_psk ⇒ life(resp) = 0)
```

- Portée : un profil, deux modes.
- Trace nominale : Réponse ml_kem de durée 86 400.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E03.
- Réfutation : Une réponse acceptée de mode ml_kem avec une durée de 0, ou de mode static_psk avec une durée de 86 400.
- Mutation : Orion accepte toute durée non nulle. Attendu : FIL-03-P02 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P03 : Orion n'accepte que le mode qu'il a demandé.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer un mode plus faible ; ADV-GW-ALT : une gateway qui répond en static_psk. Présente : une réponse correctement signée.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ selmode(resp) = m
```

- Portée : un profil, une réponse d'un autre mode.
- Trace nominale : Mode demandé égal au mode de la réponse.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E03.
- Réfutation : Une réponse acceptée d'un mode plus faible que celui demandé.
- Mutation : Orion accepte le mode sélectionné par la gateway. Attendu : FIL-03-P03 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P04 : Une requête acceptée par la gateway ne porte que les champs de son mode.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.1.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : sa propre requête aux deux matériaux. Présente : sur sa propre connexion.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ (m = ml_kem ⇒ has(req,kem_pk) ∧ ¬has(req,psk_commitment)) ∧ (m = static_psk ⇒ has(req,psk_commitment) ∧ ¬has(req,kem_pk))
```

- Portée : une gateway, deux modes.
- Trace nominale : Requête ml_kem avec sa clé KEM seule.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01.
- Réfutation : Une requête acceptée portant les deux matériaux, ou celui d'un autre mode.
- Mutation : La gateway ignore le champ qui ne correspond pas au mode. Attendu : FIL-03-P04 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P05 : Une réponse acceptée par Orion ne porte le ciphertext qu'en ml_kem.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse au champ en trop. Présente : une réponse correctement signée.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ (selmode(resp) = ml_kem ⇒ has(resp,kem_ct)) ∧ (selmode(resp) = static_psk ⇒ ¬has(resp,kem_ct))
```

- Portée : un profil, deux modes.
- Trace nominale : Réponse ml_kem avec son ciphertext.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E03.
- Réfutation : Une réponse static_psk acceptée avec un ciphertext, ou une réponse ml_kem sans ciphertext.
- Mutation : Orion ignore le ciphertext en static_psk. Attendu : FIL-03-P05 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P06 : Une réponse refusée ne laisse aucune pose : pas d'installation sans réponse acceptée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, TIM-02.
Contrat : §13 étape 8.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une valeur interdite. Présente : une réponse correctement signée.

```text
∀ t,cid,i. OrionInstallCallIssued(t,cid)@i ⇒ ∃ to,s0,c,g,resp,j. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@j ∧ j < i
```

- Portée : un profil, une réponse refusée puis une réponse acceptée.
- Trace nominale : Réponse acceptée puis installation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E02.
- Réfutation : Un appel d'installation pour une transaction dont la réponse a été refusée : Orion installe avant la validation du délai.
- Mutation : Orion pose le candidat puis valide la réponse. Attendu : FIL-03-P06 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-E01 : Une réponse nominale (mode ml_kem ou static_psk, délai de 30 secondes) est acceptée puis installée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11. Lots porteurs : TLA-04, TIM-02, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT, ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ s,t,c,tgt,ts,req,g,p,to,resp,cid,m,a,b,d,e. honnete(p) ∧ RequestSent(s,t;c,tgt,ts,m,req)@a ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@b ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@d ∧ OrionInstallCallIssued(t,cid)@e ∧ to = 30 ∧ a < b ∧ b < d ∧ d < e
```

- Portée : un profil, une gateway.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-03-E02 : Une réponse correctement signée avec un délai interdit est refusée sans installation.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11. Lots porteurs : TLA-04, TIM-02, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT, ADV-NET, ADV-PEER. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway ; ADV-GW-ALT : une gateway qui signe un délai de 46. Présente : une réponse correctement signée.

```text
∃ t,md,cto,life,g,c,resp,to,s0,a,b. honnete(p1_of(prof(s0))) ∧ ResponseSigned(t,md,cto,life;g,c,resp)@a ∧ ResponseVerifiedByOrion(t,refused,to;s0,c,g,resp)@b ∧ (cto < 1 ∨ cto > 45) ∧ a < b ∧ ¬(∃ k2,cid2. OrionInstallCallIssued(t,cid2)@k2)
```

- Portée : un profil, une gateway signant un délai de 46.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s2) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s2;a_s2) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G1,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. GatewayTrustStateRead(s2,pt_request,gq2) ; 15. ChallengeConsumed(s2,c2,t2) ; 16. RequestChecksPassed(s2,t2,ranks_1_12) ; 17. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) ; 18. SlotReserved(p1,t2,1,2,none,ml_kem) ; 19. ResponseSigned(t2,ml_kem,30,86400;g1,c2,x2) ; 20. ResponseVerifiedByOrion(t2,accepted,30;s2,c2,g1,x2) ; 21. OrionInstallCallIssued(t2,cid2) ; 22. OrionProfileInstalled(t2,cid2,false) ; 23. OrionPoseReferenceTaken(t2,never,v0) ; 24. HandshakeStarted(orion,g1,orion,2) ; 25. HandshakeCompleted(orion,g1,2) ; 26. HandshakeReadByOrion(t2,h2,ri2) ; 27. OrionHandshakeProofEvaluated(t2,accepted) ; 28. ConfirmationSent(t2,c2) ; 29. ConfirmationReceived(s2,t2) ; 30. ConfirmationAccepted(p1,t2,c2,2) ; 31. GatewayTrustStateRead(s2,pt_commit,gk2) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s2)) ; 33. CommitSigned(p1,t2,c2,2,ml_kem;g1) ; 34. CommitVerifiedByOrion(t2,accepted;s2,c2,g1) ; 35. OrionDeclaredUp(t2) ; 36. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 37. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 38. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 39. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 40. TlsFingerprintResolved(s1,f1,p1) ; 41. ChannelAuthenticatedAtGateway(s1,f1,client) ; 42. ChallengeRequested(s1) ; 43. ChallengeIssued(g1,s1,c1,b1,p1) ; 44. ChallengeVerifiedByOrion(s1,c1,accepted) ; 45. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 46. RequestReceived(s1,t1;r1) ; 47. GatewayTrustStateRead(s1,pt_request,gq1) ; 48. ChallengeConsumed(s1,c1,t1) ; 49. RequestChecksPassed(s1,t1,ranks_1_12) ; 50. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 51. SlotReserved(p1,t1,0,1,none,ml_kem) ; 52. ResponseSigned(t1,ml_kem,60,86400;g1,c1,x1) ; 53. ResponseVerifiedByOrion(t1,refused,60;s1,c1,g1,x1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-03-E03 : Une réponse correctement signée d'un mode ou d'une durée incompatibles est refusée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT, ADV-NET, ADV-PEER. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway ; ADV-GW-ALT : une gateway qui répond en static_psk. Présente : une réponse correctement signée.

```text
∃ s0,t,m,c0,tgt0,ts0,req0,md,cto,life,g,c,resp,to,a,b,d. honnete(p1_of(prof(s0))) ∧ RequestSent(s0,t;c0,tgt0,ts0,m,req0)@a ∧ ResponseSigned(t,md,cto,life;g,c,resp)@b ∧ ResponseVerifiedByOrion(t,refused,to;s0,c,g,resp)@d ∧ a < b ∧ b < d ∧ (md ≠ m ∨ life ≠ expected_life(m))
```

- Portée : un profil, une gateway.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,static_psk,30,0;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,refused,30;s1,c1,g1,x1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### AUT-01

#### AUT-01-P01 : La gateway n'accepte une requête que pour la transaction et le mode qu'Orion a envoyés.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : RequestSent(t,m) puis RequestAccepted(t,m).
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation (t,m) d'un client honnête sans RequestSent(t,m) antérieur.
- Mutation : La signature de la requête n'engage plus le mode. Attendu : AUT-01-P01 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P02 : Le challenge de la requête acceptée est celui qu'Orion a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ chal(req) = c0 ∧ c = c0
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Challenge de la connexion signé par Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont le challenge diffère de celui qu'Orion a reçu et signé.
- Mutation : La signature n'engage plus server_challenge. Attendu : AUT-01-P02 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P03 : Le matériel de clé de la requête acceptée est celui qu'Orion a émis.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ keymat(req) = keymat(req0)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Clé KEM ou engagement émis par Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont la clé KEM est remplacée par celle de l'adversaire.
- Mutation : La signature n'engage plus kem_public_key. Attendu : AUT-01-P03 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P04 : La clé WireGuard du client de la requête acceptée est celle qu'Orion a émise.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ cwg(req) = cwg(req0)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Clé du client intacte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont la clé WireGuard du client diffère de celle d'Orion.
- Mutation : La signature n'engage plus client_wg_public_key. Attendu : AUT-01-P04 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P05 : La gateway attendue (clé WireGuard, nom, empreinte PQ) de la requête acceptée est celle qu'Orion a visée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ tgt = tgt0
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : tgt égal à la cible d'Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont la cible diffère de celle d'Orion : clé WireGuard de la gateway, nom ou empreinte PQ remplacés.
- Mutation : La signature n'engage plus gateway_wg_public_key, server_name et gateway_certificate_fingerprint. Attendu : AUT-01-P05 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P06 : Le certificat PQ du client de la requête acceptée est celui qu'Orion a visé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ cfp(req) = cfp(req0)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Empreinte du certificat client intacte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation sous une autre empreinte de certificat client que celle d'Orion.
- Mutation : La signature n'engage plus l'empreinte du certificat client. Attendu : AUT-01-P06 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P07 : L'horodatage de la requête acceptée est celui qu'Orion a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ ts = ts0
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Horodatage intact.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont l'horodatage diffère de celui d'Orion.
- Mutation : La signature n'engage plus timestamp_unix. Attendu : AUT-01-P07 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P08 : Chaque requête envoyée par Orion est acceptée au plus une fois.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-09. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée d'Orion présentée deux fois ; une session d'un client honnête exige les deux clés TLS. Présente : sur deux connexions de la gateway.

```text
∀ s0,t,m,c0,tgt0,ts0,req,g,p,s,c,tgt,ts,g2,p2,s2,c2,tgt2,ts2,m2,i,k,j. RequestSent(s0,t;c0,tgt0,ts0,m,req)@j ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ RequestAccepted(g2,p2,s2,c2,t,m2;tgt2,ts2,req)@k ∧ honnete(p) ⇒ i = k
```

- Portée : une gateway, un client honnête, deux gateways.
- Trace nominale : Un RequestSent, un RequestAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : La gateway ne consomme pas le challenge et accepte un second message de requête sur la même connexion (machine d'états à une requête retirée) : deux acceptations de la même requête.
- Mutation : La gateway ne consomme pas le challenge et accepte un second message de requête sur la même connexion (machine d'états à une requête retirée) : deux acceptations de la même requête. Attendu : AUT-01-P08 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P09 : La gateway qui accepte est celle qu'Orion a choisie.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §13 étape 4 rang 4.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ tgt0 = ident(g)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Orion vise g, g accepte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Un relais, un pair malveillant ou une rotation fait accepter par g une requête visant une autre gateway.
- Mutation : MUT-02 Attendu : AUT-01-P09, AUT-01-P19 et FRA-02-P04 contredites (P19 dès que deux gateways sont dans la portée) ; FRA-02-P03 reste établie.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:65`). La gateway compare la cible à son identité servie avant toute consultation de la table des pairs.

#### AUT-01-P10 : Orion n'accepte une réponse que si la gateway du profil l'a signée pour sa transaction et son challenge.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ g = gw(prof(s0))
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : ResponseSigned puis ResponseVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée sans ResponseSigned de la gateway du profil pour (t,c).
- Mutation : Orion n'authentifie plus le signataire de la réponse. Attendu : AUT-01-P10 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P11 : Le mode accepté par Orion est celui que la gateway a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ md = selmode(resp)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Mode signé égal au mode accepté.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée dont le mode diffère du mode signé.
- Mutation : La signature de la réponse n'engage plus selected_mode. Attendu : AUT-01-P11 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P12 : Les deux identités WireGuard de la réponse acceptée sont celles qui ont été signées.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ cwg(resp) = cwg(resp2) ∧ gwg(resp) = gwg(resp2)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Identités signées égales aux identités acceptées.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée dont une clé WireGuard diffère de celle qui a été signée.
- Mutation : La signature de la réponse n'engage plus les clés WireGuard. Attendu : AUT-01-P12 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P13 : Le ciphertext de la réponse acceptée est celui que la gateway a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ kct(resp) = kct(resp2)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Ciphertext signé égal au ciphertext accepté.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée avec un ciphertext remplacé par celui de l'adversaire.
- Mutation : La signature de la réponse n'engage plus kem_ciphertext. Attendu : AUT-01-P13 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P14 : Les délais de la réponse acceptée sont ceux que la gateway a signés.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ cto = to ∧ life = life(resp)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Délais signés égaux aux délais acceptés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée dont le délai ou la durée diffère de ce qui a été signé.
- Mutation : La signature de la réponse n'engage plus les deux délais. Attendu : AUT-01-P14 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P15 : Le challenge de la réponse acceptée est celui de la requête d'Orion.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ c0,tgt0,ts0,m,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ chal(resp) = c0
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Challenge de la réponse égal à celui de la requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée pour (t) portant un autre challenge.
- Mutation : Orion ne compare pas le challenge de la réponse. Attendu : AUT-01-P15 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P16 : Les clés WireGuard de la réponse acceptée sont celles de la requête d'Orion.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ c0,tgt0,ts0,m,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ cwg(resp) = cwg(req0) ∧ gwg(resp) = gwg(req0)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Clés de la réponse égales à celles de la requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée liée à une autre clé WireGuard de la gateway.
- Mutation : Orion ne compare pas la clé de la gateway de la réponse à celle du profil. Attendu : AUT-01-P16 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P17 : La gateway qui a signé la réponse acceptée est celle qu'Orion a visée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §13 étape 3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ c0,tgt0,ts0,m,req0,j. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ j < i ∧ ident(g) = tgt0
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : g égale à la gateway visée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée signée par une autre gateway que celle visée (même CA).
- Mutation : Orion ne vérifie pas l'identité de la gateway signataire. Attendu : AUT-01-P17 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P18 : Chaque requête d'Orion est suivie d'au plus une réponse acceptée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,to2,s1,c2,g2,resp2,i,k. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ ResponseVerifiedByOrion(t,accepted,to2;s1,c2,g2,resp2)@k ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ i = k
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Une réponse acceptée par transaction.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Deux réponses acceptées pour la même transaction : une réponse rejouée.
- Mutation : Orion garde sa transaction ouverte après la première réponse. Attendu : AUT-01-P18 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P19 : Une requête d'un client honnête acceptée sur une autre connexion que celle d'Orion est exactement la requête d'Orion, pour la gateway visée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8, §17.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : relais : la clé TLS de la gateway lui fait terminer la connexion d'Orion et la clé TLS du client lui ouvre une connexion vers la gateway (les deux clés sont nécessaires : avec une seule, il n'obtient ni le challenge de la gateway ni la signature de la réponse). Présente : la requête signée par Orion, inchangée, sur la connexion qu'il a ouverte.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i,s0,c0,tgt0,ts0,req0,j. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ∧ RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ s ≠ s0 ⇒ req = req0 ∧ tgt0 = ident(g)
```

- Portée : deux gateways d'identités distinctes, un client honnête, relais ADV-C-TLS cumulé à ADV-G-TLS.
- Trace nominale : Relais : acceptation sur s de la requête envoyée sur s0.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E02.
- Réfutation : Un relais qui obtient l'acceptation d'une requête différente de celle d'Orion, ou d'une gateway différente de celle visée.
- Mutation : La requête signée n'engage plus la gateway attendue ni le challenge. Attendu : AUT-01-P19 contredite ; AUT-01-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P20 : Les octets signés de la requête dépendent de chacun des champs que le contrat dit engagés.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-10. Lots porteurs : RUST-01.
Contrat : §8.2.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : modifie un champ ; ADV-PEER : requête qu'il signe. Présente : sur la connexion de la gateway.

```text
∀ x,f,v. wf_request(x) ∧ field_of(k_request,f) ∧ v ≠ field(x,f) ⇒ sigbytes(k_request,set_field(x,f,v)) ≠ sigbytes(k_request,x)
```

- Portée : une gateway ; f_req = (version, server_challenge, transaction_id, mode, client_wg_public_key, gateway_wg_public_key, server_name, gateway_certificate_fingerprint, client_nonce, timestamp_unix, kem_public_key ou static_psk_commitment, certificate_fingerprint du client).
- Trace nominale : Chaque champ de f_req modifie les octets signés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Un champ de f_req dont la modification laisse les octets signés inchangés : champ omis de l'encodage.
- Mutation : L'encodage de la requête omet un champ de f_req. Attendu : AUT-01-P20 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P21 : Les octets signés de la réponse dépendent de chacun des champs que le contrat dit engagés.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : RUST-01.
Contrat : §8.3.
Adversaire : ADV-NET, ADV-G-MLDSA. Obtient : ADV-NET : modifie un champ ; ADV-G-MLDSA : réponse qu'il signe. Présente : sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ x,f,v. wf_response(x) ∧ field_of(k_response,f) ∧ v ≠ field(x,f) ⇒ sigbytes(k_response,set_field(x,f,v)) ≠ sigbytes(k_response,x)
```

- Portée : un profil ; f_resp = (version, transaction_id, server_challenge, selected_mode, gateway_wg_public_key, client_wg_public_key, gateway_nonce, kem_ciphertext optionnel, confirmation_timeout_secs, psk_lifetime_secs, certificate_fingerprint de la gateway).
- Trace nominale : Chaque champ de f_resp modifie les octets signés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Un champ de f_resp dont la modification laisse les octets signés inchangés : par exemple le ciphertext ou la durée de vie.
- Mutation : L'encodage de la réponse omet la durée de vie du PSK. Attendu : AUT-01-P21 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-E01 : Un accord nominal : requête d'Orion, acceptation, réponse signée, réponse acceptée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04, RUST-01.
Contrat : §7.1, §7.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,md,cto,life,resp,to,a,b,d,e. honnete(p) ∧ RequestSent(s,t;c,tgt,ts,m,req)@a ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@b ∧ ResponseSigned(t,md,cto,life;g,c,resp)@d ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@e ∧ tgt = ident(g) ∧ a < b ∧ b < d ∧ d < e
```

- Portée : une gateway, un client honnête.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-01-E02 : Relais (RPL-09) : la requête d'Orion est acceptée sur la connexion du relais avec un accord complet, sur une autre connexion que celle d'Orion.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08. Lots porteurs : TAM-03, TAM-04, RUST-01.
Contrat : §7.1, §17.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : ADV-C-TLS plus ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion, la clé TLS du client pour ouvrir la connexion vers la gateway. Présente : la requête signée par Orion, inchangée, sur la connexion du relais.

```text
∃ g,p,s,s0,c,b,t,m,tgt,ts,req,md,cto,life,resp,to,a,x,i,j,k,l. honnete(p) ∧ ChallengeIssued(g,s,c,b,p)@a ∧ RequestSent(s0,t;c,tgt,ts,m,req)@j ∧ AdversaryMessageInjected(quic,request,s0)@x ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ResponseSigned(t,md,cto,life;g,c,resp)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@l ∧ s ≠ s0 ∧ tgt = ident(g) ∧ a < j ∧ j < x ∧ x < i ∧ i < k ∧ k < l
```

- Portée : une gateway, un client honnête, un relais.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. SecretDisclosed(tls_key,p1,gen1,conn,1,pre) ; 4. SecretDisclosed(tls_key,g1,gen1,conn,1,pre) ; 5. OrionNegotiationStarted(pr1,connect,3;a_o11) ; 6. OrionTrustStateRead(pr1,pt_conn,on_o11;a_o11) ; 7. ChannelAuthenticatedAtOrion(o11,gl1,pin) ; 8. GatewayTrustStateRead(s11,pt_conn,gc_s11) ; 9. TlsFingerprintResolved(s11,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s11,f1,client) ; 11. ChallengeRequested(o11) ; 12. ChallengeIssued(g1,s11,c11,b1,p1) ; 13. ChallengeVerifiedByOrion(o11,c11,accepted) ; 14. RequestSent(o11,t11;c11,G1,1000,ml_kem,r11) ; 15. AdversaryMessageInjected(quic,request,o11) ; 16. RequestReceived(s11,t11;r11) ; 17. GatewayTrustStateRead(s11,pt_request,gq11) ; 18. ChallengeConsumed(s11,c11,t11) ; 19. RequestChecksPassed(s11,t11,ranks_1_12) ; 20. RequestAccepted(g1,p1,s11,c11,t11,ml_kem;G1,1000,r11) ; 21. SlotReserved(p1,t11,10,11,none,ml_kem) ; 22. ResponseSigned(t11,ml_kem,30,86400;g1,c11,x11) ; 23. ResponseVerifiedByOrion(t11,accepted,30;o11,c11,g1,x11) ; 24. OrionInstallCallIssued(t11,cid11) ; 25. OrionProfileInstalled(t11,cid11,false) ; 26. OrionPoseReferenceTaken(t11,never,v0) ; 27. HandshakeStarted(orion,g1,orion,11) ; 28. HandshakeCompleted(orion,g1,11) ; 29. HandshakeReadByOrion(t11,h11,ri11) ; 30. OrionHandshakeProofEvaluated(t11,accepted) ; 31. ConfirmationSent(t11,c11) ; 32. ConfirmationReceived(s11,t11) ; 33. ConfirmationAccepted(p1,t11,c11,11) ; 34. GatewayTrustStateRead(s11,pt_commit,gk11) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s11)) ; 36. CommitSigned(p1,t11,c11,11,ml_kem;g1) ; 37. CommitVerifiedByOrion(t11,accepted;o11,c11,g1) ; 38. OrionDeclaredUp(t11)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-01-P22 : Une réponse vérifiée par Orion pour sa requête suppose que la gateway a accepté cette requête, mode et transaction compris.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §13 étape 6.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i,c0,tgt0,ts0,m,req0,j. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ RequestSent(s0,t;c0,tgt0,ts0,m,req0)@j ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ s,p,tgt,ts,k. RequestAccepted(g,p,s,c0,t,m;tgt,ts,req0)@k ∧ k < i ∧ selmode(resp) = m
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : La gateway signe une réponse pour une requête refusée ou jamais acceptée.
- Mutation : La gateway signe une réponse pour une requête refusée ou jamais acceptée. Attendu : AUT-01-P22 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P23 : La gateway_nonce de la réponse vérifiée est celle que la gateway a signée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §10.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ gnonce(resp) = gnonce(resp2)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : La gateway_nonce est retirée des octets signés de la réponse.
- Mutation : La gateway_nonce est retirée des octets signés de la réponse. Attendu : AUT-01-P23 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

### AUT-02

#### AUT-02-P01 : Une confirmation acceptée d'un client honnête a été envoyée par Orion pour la même transaction et le même challenge.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §11.2 étape 2.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : ADV-C-TLS : la clé TLS du client pour ouvrir une connexion ; ADV-G-TLS cumulé à ADV-C-TLS : la confirmation d'une session honnête. Présente : sur la connexion du client.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ∧ honnete(p) ⇒ ∃ j. ConfirmationSent(t,c)@j ∧ j < i
```

- Portée : une gateway, un client honnête.
- Trace nominale : ConfirmationSent puis ConfirmationAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation acceptée pour (t,c) sans ConfirmationSent antérieur : l'adversaire avec la clé TLS du client la fabrique.
- Mutation : La gateway accepte la confirmation sans vérifier la signature. Attendu : AUT-02-P01 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P02 : Une confirmation envoyée par Orion n'est acceptée qu'une fois.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §11.2.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : ADV-C-TLS : la clé TLS du client pour ouvrir une connexion ; ADV-G-TLS cumulé à ADV-C-TLS : la confirmation d'une session honnête. Présente : sur deux connexions.

```text
∀ t,c,j,p,gen,p2,gen2,i,k. ConfirmationSent(t,c)@j ∧ ConfirmationAccepted(p,t,c,gen)@i ∧ ConfirmationAccepted(p2,t,c,gen2)@k ⇒ i = k
```

- Portée : une gateway, un client honnête.
- Trace nominale : Un envoi, une acceptation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Deux acceptations de la même confirmation.
- Mutation : La gateway ne retire pas la transaction `preparing` à l'acceptation. Attendu : AUT-02-P02 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P03 : La confirmation acceptée est signée par la clé PQ du certificat lié à la requête.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §8.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; la clé PQ d'une autre génération du pair. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,g,s,m,tgt,ts,req,i,k. ConfirmationAccepted(p,t,c,gen)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ⇒ verifier_key(conf(t,c)) = pqkey(cert_of(req))
```

- Portée : une gateway, un pair à deux générations.
- Trace nominale : Clé de vérification égale à celle du certificat de la requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation vérifiée sous une autre clé du même pair (autre génération).
- Mutation : La gateway vérifie la confirmation sous n'importe quelle clé admise pour le pair. Attendu : AUT-02-P03 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P04 : La confirmation acceptée est vérifiée sous le domaine de la confirmation.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §8.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une signature d'un autre type par le même signataire. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ sigctx(k_confirmation,conf(t,c)) = dom_confirmation
```

- Portée : une gateway.
- Trace nominale : Contexte pq-confirmation-v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation acceptée sous un autre contexte, par exemple celui du commit.
- Mutation : La gateway vérifie la confirmation sous le contexte du commit. Attendu : AUT-02-P04 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P05 : Une confirmation acceptée suit la requête acceptée et la réponse signée de la même transaction.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §11.2.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; un identifiant de transaction. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ ∃ g,s,m,tgt,ts,req,md,cto,life,resp,a,b. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ ResponseSigned(t,md,cto,life;g,c,resp)@b ∧ a < b ∧ b < i
```

- Portée : une gateway, un client.
- Trace nominale : RequestAccepted, ResponseSigned, ConfirmationAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation acceptée sans requête acceptée ni réponse signée de la même transaction.
- Mutation : La gateway accepte une confirmation pour une transaction qui n'a pas reçu de réponse. Attendu : AUT-02-P05 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P06 : Une confirmation acceptée porte la génération courante du slot.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étape 1.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une confirmation ancienne. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ ∃ gb,prev,m,j. SlotReserved(p,t,gb,gen,prev,m)@j ∧ j < i ∧ ¬(∃ t2,gb2,ga2,prev2,m2,k. SlotReserved(p,t2,gb2,ga2,prev2,m2)@k ∧ j < k ∧ k < i ∧ t2 ≠ t)
```

- Portée : une gateway, deux transactions successives du même pair.
- Trace nominale : SlotReserved puis ConfirmationAccepted sans autre réservation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01, AUT-02-E02.
- Réfutation : Une confirmation acceptée après qu'une autre transaction a pris le slot du pair.
- Mutation : La gateway compare la génération seulement au premier verrou (D-04). Attendu : AUT-02-P06 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P07 : Un commit signé implique une confirmation acceptée de la même transaction et du même challenge.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étapes 2 à 5.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une transaction sans confirmation. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,m,g,i. CommitSigned(p,t,c,gen,m;g)@i ⇒ ∃ j. ConfirmationAccepted(p,t,c,gen)@j ∧ j < i
```

- Portée : une gateway, un client.
- Trace nominale : ConfirmationAccepted puis CommitSigned.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit signé sans confirmation acceptée : la gateway signe le commit à la réception de la requête.
- Mutation : La gateway signe le commit avant d'accepter la confirmation. Attendu : AUT-02-P07 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P08 : Un commit vérifié par Orion a été signé par la gateway pour la même transaction et le même challenge.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4, §8.4.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion ; ADV-G-MLDSA : la clé ML-DSA pour signer. Présente : un commit forgé ou signé sur une connexion qu'il ne termine pas.

```text
∀ t,s0,c,g,i. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ ∃ p,gen,m,j. CommitSigned(p,t,c,gen,m;g)@j ∧ j < i
```

- Portée : un profil, une gateway.
- Trace nominale : CommitSigned puis CommitVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit accepté par Orion sans CommitSigned de la gateway pour (t,c).
- Mutation : Orion n'authentifie pas la signature du commit. Attendu : AUT-02-P08 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P09 : Un commit signé n'est vérifié qu'une fois par Orion.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS ; ADV-G-MLDSA : un commit signé obtenu. Présente : le même commit présenté deux fois (ADV-G-MLDSA : sur une connexion qu'il ne termine pas : exige ADV-G-TLS cumulé).

```text
∀ t,s0,c,g,s1,i,k. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ CommitVerifiedByOrion(t,accepted;s1,c,g)@k ⇒ i = k
```

- Portée : un profil, une gateway.
- Trace nominale : Une vérification.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Deux vérifications du même commit.
- Mutation : Orion ne ferme pas la transaction après la première vérification. Attendu : AUT-02-P09 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P10 : Le commit vérifié par Orion l'est sous la clé de la leaf gateway employée.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4, §13 étape 7.
Adversaire : ADV-G-MLDSA, ADV-G-TLS. Obtient : ADV-G-MLDSA : la clé d'une autre leaf autorisée. Présente : un commit signé par cette leaf.

```text
∀ t,s0,c,g,to,resp,i,k. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@k ∧ (¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(mldsa_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i) ∨ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(tls_key,gw(prof(s0)),dg,dsc,dx,dph)@dd ∧ dd < i)) ⇒ verifier_key(commit(t,c)) = pqkey_of_leaf(gleaf(resp))
```

- Portée : un profil, deux leafs gateway.
- Trace nominale : Clé du commit égale à celle de la leaf de la réponse.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit vérifié sous une autre leaf autorisée que celle de la réponse.
- Mutation : Orion vérifie le commit sous la clé PQ du profil, sans retenir la leaf de la réponse. Attendu : AUT-02-P10 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P11 : Le commit vérifié par Orion l'est sous le domaine du commit.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-10. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4, §8.4.
Adversaire : ADV-G-MLDSA, ADV-G-TLS. Obtient : ADV-G-MLDSA : une signature d'un autre type par la même clé. Présente : présentée comme commit.

```text
∀ t,s0,c,g,i. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ⇒ sigctx(k_commit,commit(t,c)) = dom_commit
```

- Portée : un profil.
- Trace nominale : Contexte pq-commit-v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit accepté sous un autre contexte.
- Mutation : Orion vérifie le commit sous le contexte de la confirmation. Attendu : AUT-02-P11 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P12 : Un commit n'est signé que pour la génération courante du slot, jamais révoquée ni supplantée.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étapes 1 et 5.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une confirmation ancienne. Présente : après la révocation.

```text
∀ p,t,c,gen,m,g,i. CommitSigned(p,t,c,gen,m;g)@i ⇒ ∃ gb,prev,j. SlotReserved(p,t,gb,gen,prev,m)@j ∧ j < i ∧ ¬(∃ t2,gb2,ga2,prev2,m2,k. SlotReserved(p,t2,gb2,ga2,prev2,m2)@k ∧ j < k ∧ k < i ∧ t2 ≠ t) ∧ ¬(∃ x1,x2,x3,k2. SlotRevoked(p,x1,x2,x3)@k2 ∧ j < k2 ∧ k2 < i)
```

- Portée : une gateway, une révocation de slot entre confirmation et commit.
- Trace nominale : SlotReserved puis CommitSigned sans autre événement de slot.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01, AUT-02-E02.
- Réfutation : Un commit signé après qu'une révocation de slot ou une autre réservation a changé la génération.
- Mutation : La gateway signe le commit sans revérifier la génération sous le verrou. Attendu : AUT-02-P12 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-E01 : Confirmation et commit nominaux, de la requête à la déclaration de fin.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §7.4.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,md,cto,life,resp,to,gb,prev,gen,a,b,d,e,f,h,k,l. honnete(p) ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ SlotReserved(p,t,gb,gen,prev,m)@b ∧ ResponseSigned(t,md,cto,life;g,c,resp)@d ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g,resp)@e ∧ ConfirmationSent(t,c)@f ∧ ConfirmationAccepted(p,t,c,gen)@h ∧ CommitSigned(p,t,c,gen,m;g)@k ∧ CommitVerifiedByOrion(t,accepted;s,c,g)@l ∧ a < b ∧ b < d ∧ d < e ∧ e < f ∧ f < h ∧ h < k ∧ k < l
```

- Portée : une gateway, un client honnête.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-02-E02 : Une autre transaction prend le slot du pair avant la confirmation : la confirmation tardive est reçue et non acceptée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étape 1.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-NET, ADV-PEER. Obtient : ADV-C-TLS : la confirmation d'une session passée. Présente : sur la connexion du pair.

```text
∃ p,t,t2,gb,ga,prev,gb2,ga2,prev2,m,m2,s,w,x1,x2,x3,a,b,d,e,f. honnete(p) ∧ SlotReserved(p,t,gb,ga,prev,m)@a ∧ PeerRemoveIssued(p,w)@e ∧ SlotRevoked(p,x1,x2,x3)@f ∧ SlotReserved(p,t2,gb2,ga2,prev2,m2)@b ∧ ConfirmationReceived(s,t)@d ∧ a < e ∧ e < f ∧ f < b ∧ b < d ∧ t ≠ t2 ∧ ¬(∃ c,gen,k. ConfirmationAccepted(p,t,c,gen)@k)
```

- Portée : une gateway, deux transactions.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s2) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s2;a_s2) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G1,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. GatewayTrustStateRead(s2,pt_request,gq2) ; 15. ChallengeConsumed(s2,c2,t2) ; 16. RequestChecksPassed(s2,t2,ranks_1_12) ; 17. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) ; 18. SlotReserved(p1,t2,1,2,none,ml_kem) ; 19. ResponseSigned(t2,ml_kem,30,86400;g1,c2,x2) ; 20. ResponseVerifiedByOrion(t2,accepted,30;s2,c2,g1,x2) ; 21. OrionInstallCallIssued(t2,cid2) ; 22. OrionProfileInstalled(t2,cid2,false) ; 23. OrionPoseReferenceTaken(t2,never,v0) ; 24. HandshakeStarted(orion,g1,orion,2) ; 25. HandshakeCompleted(orion,g1,2) ; 26. HandshakeReadByOrion(t2,h2,ri2) ; 27. OrionHandshakeProofEvaluated(t2,accepted) ; 28. ConfirmationSent(t2,c2) ; 29. ConfirmationReceived(s2,t2) ; 30. ConfirmationAccepted(p1,t2,c2,2) ; 31. GatewayTrustStateRead(s2,pt_commit,gk2) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s2)) ; 33. CommitSigned(p1,t2,c2,2,ml_kem;g1) ; 34. CommitVerifiedByOrion(t2,accepted;s2,c2,g1) ; 35. OrionDeclaredUp(t2) ; 36. OrionNegotiationStarted(pr1,connect,1;a_s20) ; 37. OrionTrustStateRead(pr1,pt_conn,on_s20;a_s20) ; 38. ChannelAuthenticatedAtOrion(s20,gl1,pin) ; 39. GatewayTrustStateRead(s20,pt_conn,gc_s20) ; 40. TlsFingerprintResolved(s20,f1,p1) ; 41. ChannelAuthenticatedAtGateway(s20,f1,client) ; 42. ChallengeRequested(s20) ; 43. ChallengeIssued(g1,s20,c20,b1,p1) ; 44. ChallengeVerifiedByOrion(s20,c20,accepted) ; 45. RequestSent(s20,t20;c20,G1,1000,ml_kem,r20) ; 46. RequestReceived(s20,t20;r20) ; 47. GatewayTrustStateRead(s20,pt_request,gq20) ; 48. ChallengeConsumed(s20,c20,t20) ; 49. RequestChecksPassed(s20,t20,ranks_1_12) ; 50. RequestAccepted(g1,p1,s20,c20,t20,ml_kem;G1,1000,r20) ; 51. SlotReserved(p1,t20,19,20,none,ml_kem) ; 52. ResponseSigned(t20,ml_kem,30,86400;g1,c20,x20) ; 53. ResponseVerifiedByOrion(t20,accepted,30;s20,c20,g1,x20) ; 54. OrionInstallCallIssued(t20,cid20) ; 55. OrionProfileInstalled(t20,cid20,false) ; 56. OrionPoseReferenceTaken(t20,never,v0) ; 57. HandshakeStarted(orion,g1,orion,20) ; 58. HandshakeCompleted(orion,g1,20) ; 59. HandshakeReadByOrion(t20,h20,ri20) ; 60. OrionHandshakeProofEvaluated(t20,accepted) ; 61. ConfirmationSent(t20,c20) ; 62. PeerRemoveIssued(p1,cli) ; 63. SlotRevoked(p1,19,20,pending) ; 64. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 65. OrionNegotiationStarted(pr1,connect,2;a_s21) ; 66. OrionTrustStateRead(pr1,pt_conn,on_s21;a_s21) ; 67. ChannelAuthenticatedAtOrion(s21,gl1,pin) ; 68. GatewayTrustStateRead(s21,pt_conn,gc_s21) ; 69. TlsFingerprintResolved(s21,f1,p1) ; 70. ChannelAuthenticatedAtGateway(s21,f1,client) ; 71. ChallengeRequested(s21) ; 72. ChallengeIssued(g1,s21,c21,b1,p1) ; 73. ChallengeVerifiedByOrion(s21,c21,accepted) ; 74. RequestSent(s21,t21;c21,G1,1000,ml_kem,r21) ; 75. RequestReceived(s21,t21;r21) ; 76. GatewayTrustStateRead(s21,pt_request,gq21) ; 77. ChallengeConsumed(s21,c21,t21) ; 78. RequestChecksPassed(s21,t21,ranks_1_12) ; 79. RequestAccepted(g1,p1,s21,c21,t21,ml_kem;G1,1000,r21) ; 80. SlotReserved(p1,t21,20,21,none,ml_kem) ; 81. ConfirmationReceived(s20,t20)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### AUT-03

#### AUT-03-P01 : Orion n'envoie la confirmation qu'après avoir évalué favorablement la preuve de handshake.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §7.3, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,c,i. ConfirmationSent(t,c)@i ⇒ ∃ j. OrionHandshakeProofEvaluated(t,accepted)@j ∧ j < i
```

- Portée : un profil, une gateway.
- Trace nominale : Preuve acceptée puis confirmation.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une confirmation envoyée sans preuve acceptée antérieure : Orion confirme dès la pose.
- Mutation : Orion envoie la confirmation à l'installation, sans attendre le handshake. Attendu : AUT-03-P01 contredite ; AUT-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/backend/negotiation.rs:601`). Orion attend la preuve du handshake puis appelle confirm.

#### AUT-03-P02 : L'évaluation favorable de la preuve suit l'installation complète du candidat.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. OrionHandshakeProofEvaluated(t,accepted)@i ⇒ ∃ cid,a,b. OrionInstallCallIssued(t,cid)@a ∧ OrionProfileInstalled(t,cid,false)@b ∧ a < b ∧ b < i
```

- Portée : un profil, une installation partielle.
- Trace nominale : Appel, installation complète, preuve.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une preuve acceptée après une installation partielle ou sans appel d'installation.
- Mutation : Orion évalue la preuve sans attendre le retour d'installation. Attendu : AUT-03-P02 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P03 : La référence de handshake est établie à la pose, jamais inconnue pour une preuve acceptée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2 (D-56).
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. OrionHandshakeProofEvaluated(t,accepted)@i ⇒ ∃ cid,k,v,b,r. OrionProfileInstalled(t,cid,false)@b ∧ OrionPoseReferenceTaken(t,k,v)@r ∧ b < r ∧ r < i ∧ k ≠ unknown
```

- Portée : un profil, un pair recréé puis un pair conservé.
- Trace nominale : Installation, référence prise, preuve.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une preuve acceptée dont la référence a été prise avant la pose ou n'est pas connue.
- Mutation : Orion prend la référence avant l'installation. Attendu : AUT-03-P03 contredite ; AUT-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/backend/negotiation.rs:625`). La référence est prise après la pose puis le handshake attendu est attendu.

#### AUT-03-P04 : Le handshake lu par Orion est strictement plus récent que la référence de pose.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,k,rv,i,r. OrionHandshakeProofEvaluated(t,accepted)@i ∧ OrionPoseReferenceTaken(t,k,rv)@r ⇒ ∃ hv,ri,h. HandshakeReadByOrion(t,hv,ri)@h ∧ r < h ∧ h < i ∧ newer(hv,rv,k)
```

- Portée : un profil, un handshake ancien.
- Trace nominale : Lecture plus récente que la référence.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Orion accepte la preuve sur une lecture qui n'est pas strictement plus récente que la référence, ou sans aucune lecture.
- Mutation : Orion accepte la preuve sur une lecture qui n'est pas strictement plus récente que la référence, ou sans aucune lecture. Attendu : AUT-03-P04 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P05 : Une référence inconnue fait échouer la preuve.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2 (D-56).
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,v,i,r. OrionPoseReferenceTaken(t,unknown,v)@r ∧ OrionHandshakeProofEvaluated(t,accepted)@i ⇒ 0 = 1
```

- Portée : un profil, une référence illisible.
- Trace nominale : Aucune trace : la référence inconnue refuse.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E03.
- Réfutation : Une preuve acceptée après une référence inconnue : Orion traite l'inconnu comme « jamais ».
- Mutation : Orion remplace la référence inconnue par « aucun handshake ». Attendu : AUT-03-P05 contredite ; AUT-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/backend/negotiation.rs:683`). Une référence inconnue est refusée dans l'attente du handshake.

#### AUT-03-P06 : Orion ne déclare la négociation terminée qu'après la vérification du commit.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §7.4.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. OrionDeclaredUp(t)@i ⇒ ∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i
```

- Portée : un profil, un commit non vérifié.
- Trace nominale : Commit vérifié puis fin déclarée.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une fin déclarée sans commit vérifié : Orion déclare Up à l'envoi de la confirmation.
- Mutation : Orion déclare la fin à l'envoi de la confirmation. Attendu : AUT-03-P06 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P07 : Un commit non reçu avant l'expiration de l'attente d'Orion ne produit aucune fin déclarée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.5, §4.5 (D-47).
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ⇒ ¬(∃ k. OrionDeclaredUp(t)@k)
```

- Portée : un profil, un commit perdu.
- Trace nominale : Attente expirée, aucune fin déclarée.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E02.
- Réfutation : Une fin déclarée après l'expiration de l'attente du commit sans vérification : Orion déclare Up à l'expiration.
- Mutation : Orion déclare la fin à l'expiration de l'attente du commit. Attendu : AUT-03-P07 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P08 : Après une attente de commit expirée, aucune tentative du profil ne commence sans échec enregistré, sauf celles que lance VpnController::connect (connexion de l'utilisateur, réparation par handshake vieilli).

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.5.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ∧ r ≠ connect ∧ r ≠ repair ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k
```

- Portée : un profil, un commit perdu ; toute tentative ultérieure du profil est visée (reprise, renouvellement), sauf celles de raison connect (connexion demandée par l'utilisateur) et repair (réparation par handshake vieilli) : toutes deux passent par VpnController::connect, qui interrompt la tâche en cours sans attendre sa fin.
- Trace nominale : Attente expirée puis échec de tentative.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E02.
- Réfutation : Une trace où, après l'expiration de l'attente du commit de t, une tentative du profil commence avec une raison autre que connect et repair (reprise, renouvellement) sans qu'un échec de la tentative de t soit enregistré entre les deux.
- Mutation : Après l'expiration de l'attente, Orion lance une nouvelle tentative sans enregistrer l'échec de la précédente. Attendu : AUT-03-P08 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P09 : Les lectures du backend ne reculent pas avant la référence prise à la pose.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : EXP-01, EXP-02, TLA-04.
Contrat : §11.2, §13 étape 8.
Adversaire : ADV-FAULT. Obtient : ADV-FAULT : panne ou comportement du backend. Présente : sans objet : lecture du backend.

```text
∀ t,k,rv,hv,ri,r,h. OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ∧ r < h ⇒ at(rv) ≤ at(hv)
```

- Portée : les backends Linux et Windows, un pair recréé puis un pair conservé.
- Trace nominale : Lecture jamais antérieure à la référence.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-09 (un handshake WireGuard réussi utilise les clés et le PSK effectivement sélectionnés ; n'est utilisée par aucun énoncé d'ordre d'AUT-03).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une lecture après référence plus ancienne que la référence : le backend remet à zéro le dernier handshake au recréement du pair.
- Mutation : Le backend renvoie 0 pour un pair recréé puis un horodatage plus ancien. Attendu : AUT-03-P09 contredite sur la cible ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-E01 : Un ordre nominal côté Orion : pose, référence, handshake, preuve, confirmation, vérification du commit, fin.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15. Lots porteurs : TLA-04, EXP-01, EXP-02.
Contrat : §7.3, §7.4, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA, ADV-FAULT. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ t,cid,k,rv,hv,ri,c,s0,g,a,b,r,h,e,f,l,u. honnete(p1_of(profile_of(t))) ∧ OrionInstallCallIssued(t,cid)@a ∧ OrionProfileInstalled(t,cid,false)@b ∧ OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ∧ OrionHandshakeProofEvaluated(t,accepted)@e ∧ ConfirmationSent(t,c)@f ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@l ∧ OrionDeclaredUp(t)@u ∧ a < b ∧ b < r ∧ r < h ∧ h < e ∧ e < f ∧ f < l ∧ l < u ∧ k ≠ unknown ∧ newer(hv,rv,k)
```

- Portée : un profil, une gateway.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1)
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-03-E02 : Le commit est perdu : l'attente d'Orion expire et la tentative échoue.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15. Lots porteurs : TLA-04.
Contrat : §11.5.
Adversaire : ADV-G-TLS, ADV-G-MLDSA, ADV-FAULT. Obtient : ADV-FAULT : le commit est perdu. Présente : sans objet.

```text
∃ t,c,f,e,r,n,na,cause,psk,x,y. honnete(p1_of(profile_of(t))) ∧ ConfirmationSent(t,c)@f ∧ TimerExpired(commit_wait,orion,t)@e ∧ NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@x ∧ OrionNegotiationStarted(profile_of(t),r,n;na)@y ∧ f < e ∧ e < x ∧ x < y ∧ ¬(∃ s0,g,l. CommitVerifiedByOrion(t,accepted;s0,c,g)@l) ∧ ¬(∃ u. OrionDeclaredUp(t)@u)
```

- Portée : un profil, une gateway, un commit perdu.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. OrionNegotiationStarted(pr1,connect,2;a_s3) ; 37. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 38. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 39. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 40. TlsFingerprintResolved(s3,f1,p1) ; 41. ChannelAuthenticatedAtGateway(s3,f1,client) ; 42. ChallengeRequested(s3) ; 43. ChallengeIssued(g1,s3,c3,b1,p1) ; 44. ChallengeVerifiedByOrion(s3,c3,accepted) ; 45. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 46. RequestReceived(s3,t3;r3) ; 47. GatewayTrustStateRead(s3,pt_request,gq3) ; 48. ChallengeConsumed(s3,c3,t3) ; 49. RequestChecksPassed(s3,t3,ranks_1_12) ; 50. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 51. SlotReserved(p1,t3,2,3,none,ml_kem) ; 52. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 53. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 54. OrionInstallCallIssued(t3,cid3) ; 55. OrionProfileInstalled(t3,cid3,false) ; 56. OrionPoseReferenceTaken(t3,never,v0) ; 57. HandshakeStarted(orion,g1,orion,3) ; 58. HandshakeCompleted(orion,g1,3) ; 59. HandshakeReadByOrion(t3,h3,ri3) ; 60. OrionHandshakeProofEvaluated(t3,accepted) ; 61. ConfirmationSent(t3,c3) ; 62. TimerExpired(commit_wait,orion,t3) ; 63. NegotiationAttemptFailed(pr1,2,commit_timeout,unchanged) ; 64. OrionNegotiationStarted(pr1,retry,3;a_n1)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-03-E03 : Une référence inconnue fait échouer la preuve.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15. Lots porteurs : TLA-04.
Contrat : §11.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA, ADV-FAULT. Obtient : ADV-FAULT : le backend refuse la lecture. Présente : sans objet.

```text
∃ t,v,r,e. honnete(p1_of(profile_of(t))) ∧ OrionPoseReferenceTaken(t,unknown,v)@r ∧ OrionHandshakeProofEvaluated(t,refused)@e ∧ r < e
```

- Portée : un profil, un backend dont la lecture échoue.
- Trace nominale : 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionPoseReferenceTaken(t7,unknown,v0) ; 4. OrionHandshakeProofEvaluated(t7,refused)
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-03-P10 : Le handshake qu'Orion accepte, avec la gateway du profil, a eu lieu après l'installation du candidat.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,cid,i,b. OrionHandshakeProofEvaluated(t,accepted)@i ∧ OrionProfileInstalled(t,cid,false)@b ⇒ ∃ hv,ri,h,w,ini,x0,ss,x,cc. HandshakeReadByOrion(t,hv,ri)@h ∧ HandshakeStarted(orion,w,ini,x0)@ss ∧ HandshakeCompleted(orion,w,x)@cc ∧ b < ss ∧ ss < cc ∧ cc < h ∧ h < i ∧ at(hv) = x ∧ w = gw(profile_of(t))
```

- Portée : un profil, un handshake ancien.
- Trace nominale : Voir la trace de l'atteignabilité citée.
- Hypothèses : HYP-09 (un handshake WireGuard réussi utilise les clés et le PSK effectivement sélectionnés) ; HYP-18 (le backend expose la lecture du dernier handshake selon le contrat d'interface).
- Atteignabilité : AUT-03-E01.
- Réfutation : Orion accepte un handshake antérieur ou fait avec l'ancien PSK.
- Mutation : Orion accepte un handshake antérieur ou fait avec l'ancien PSK. Attendu : AUT-03-P10 contredite ; l'atteignabilité citée reste atteinte.
- Rust : non_examinée. À établir.
<!-- END:proprietes -->

## Rejeux

Aucun cas de rejeu n'est déclaré dans ce lot. Les deux cas que PROP-FRA lui transmet, RPL-09 et RPL-18, reçoivent leur réponse dans la table
des transmissions reçues (section Frontières et transmissions).

<!-- BEGIN:rejeux -->
| Cas | Message | D'où | Vers où | Phase | Cache | Redémarrage | Divulgation | Profils | Obtient | Présente | Exclu par | Événement attendu | Menaces | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
<!-- END:rejeux -->

<!-- BEGIN:profils -->
| Trace | Profils | Propriétés visées | Résumé | Événements |
| --- | --- | --- | --- | --- |
| PT-NET | ADV-NET | IDE-01-P01, IDE-01-P02, IDE-01-P03, IDE-01-P04, IDE-01-P05, IDE-01-P07, IDE-01-P13, IDE-02-P01, IDE-04-P10, FIL-03-P04, IDE-03-P16 | Exécutions honnêtes complètes, puis le dernier vol de poignée de main perdu côté client. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. OrionNegotiationStarted(pr1,connect,1;a_s8) ; 111. OrionTrustStateRead(pr1,pt_conn,on_s8;a_s8) ; 112. ChannelAuthenticatedAtOrion(s8,gl1,pin) ; 113. NetworkDeliveryFault(quic,client_flight,lost) |
| PT-TLSC | ADV-C-TLS | IDE-01-P05, IDE-01-P06, IDE-02-P01, IDE-02-P07, IDE-02-P08, IDE-02-P09, IDE-03-P01, IDE-03-P02, IDE-03-P03, IDE-03-P04, IDE-03-P05, IDE-03-P06, IDE-03-P07, IDE-04-P11, AUT-01-P01, AUT-01-P02, AUT-01-P03, AUT-01-P04, AUT-01-P05, AUT-01-P06, AUT-01-P07, AUT-01-P08, AUT-01-P09, AUT-01-P19, AUT-02-P01, AUT-02-P02, AUT-02-P03, AUT-02-P04, AUT-02-P05, AUT-02-P06, AUT-02-P07, AUT-02-P12 | La clé TLS du client est à l'adversaire : il ouvre une connexion et injecte une requête non signée par le client, refusée. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. SecretDisclosed(tls_key,p1,gen1,conn,1,pre) ; 111. OrionNegotiationStarted(pr1,connect,9;a_n2) ; 112. GatewayTrustStateRead(s9,pt_conn,gc_s9) ; 113. TlsFingerprintResolved(s9,f1,p1) ; 114. ChannelAuthenticatedAtGateway(s9,f1,client) ; 115. ChallengeIssued(g1,s9,c9,b1,p1) ; 116. AdversaryMessageInjected(quic,request,none) ; 117. RequestReceived(s9,t9;r9) ; 118. RequestRejected(s9,signature,none,bad_signature) |
| PT-TLSG | ADV-G-TLS | IDE-01-P07, IDE-01-P08, IDE-01-P09, IDE-01-P10, IDE-01-P11, IDE-03-P11, IDE-03-P12, IDE-03-P14, AUT-01-P01, AUT-01-P02, AUT-01-P03, AUT-01-P04, AUT-01-P05, AUT-01-P06, AUT-01-P07, AUT-01-P08, AUT-01-P09, AUT-01-P10, AUT-01-P11, AUT-01-P12, AUT-01-P13, AUT-01-P14, AUT-01-P15, AUT-01-P16, AUT-01-P17, AUT-01-P18, AUT-01-P19, AUT-01-P22, AUT-01-P23, AUT-02-P01, AUT-02-P02, AUT-02-P08, AUT-02-P09, AUT-02-P10, AUT-02-P11, AUT-03-P01, AUT-03-P02, AUT-03-P03, AUT-03-P04, AUT-03-P05, AUT-03-P06, AUT-03-P07, AUT-03-P08, AUT-03-P10 | La clé TLS de la gateway est à l'adversaire. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. SecretDisclosed(tls_key,g1,gen1,conn,1,pre) ; 111. AdversaryMessageInjected(quic,request,none) |
| PT-MLDSAG | ADV-G-MLDSA | IDE-01-P11, IDE-01-P12, IDE-03-P10, IDE-03-P11, IDE-03-P14, FIL-03-P01, FIL-03-P02, FIL-03-P03, FIL-03-P05, FIL-03-P06, AUT-01-P01, AUT-01-P02, AUT-01-P03, AUT-01-P04, AUT-01-P05, AUT-01-P06, AUT-01-P07, AUT-01-P09, AUT-01-P10, AUT-01-P11, AUT-01-P12, AUT-01-P13, AUT-01-P14, AUT-01-P15, AUT-01-P16, AUT-01-P17, AUT-01-P18, AUT-01-P22, AUT-01-P23, AUT-02-P08, AUT-02-P09, AUT-02-P10, AUT-02-P11, AUT-03-P01, AUT-03-P02, AUT-03-P03, AUT-03-P04, AUT-03-P05, AUT-03-P06, AUT-03-P07, AUT-03-P08, AUT-03-P10 | La clé ML-DSA de la gateway est à l'adversaire : une réponse hors bornes est refusée. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. SecretDisclosed(mldsa_key,g1,gen1,conn,1,pre) ; 111. OrionNegotiationStarted(pr1,connect,1;a_s10) ; 112. OrionTrustStateRead(pr1,pt_conn,on_s10;a_s10) ; 113. ChannelAuthenticatedAtOrion(s10,gl1,pin) ; 114. GatewayTrustStateRead(s10,pt_conn,gc_s10) ; 115. TlsFingerprintResolved(s10,f1,p1) ; 116. ChannelAuthenticatedAtGateway(s10,f1,client) ; 117. ChallengeRequested(s10) ; 118. ChallengeIssued(g1,s10,c10,b1,p1) ; 119. ChallengeVerifiedByOrion(s10,c10,accepted) ; 120. RequestSent(s10,t10;c10,G1,1000,ml_kem,r10) ; 121. RequestReceived(s10,t10;r10) ; 122. GatewayTrustStateRead(s10,pt_request,gq10) ; 123. ChallengeConsumed(s10,c10,t10) ; 124. RequestChecksPassed(s10,t10,ranks_1_12) ; 125. RequestAccepted(g1,p1,s10,c10,t10,ml_kem;G1,1000,r10) ; 126. SlotReserved(p1,t10,9,10,none,ml_kem) ; 127. ResponseSigned(t10,ml_kem,60,86400;g1,c10,x10) ; 128. ResponseVerifiedByOrion(t10,refused,60;s10,c10,g1,x10) |
| PT-GWALT | ADV-GW-ALT | FIL-03-P01, FIL-03-P02, FIL-03-P03, FIL-03-P05, FIL-03-P06 | Gateway défaillante : réponses hors bornes ou d'un autre mode, refusées. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. OrionNegotiationStarted(pr1,connect,1;a_s10) ; 111. OrionTrustStateRead(pr1,pt_conn,on_s10;a_s10) ; 112. ChannelAuthenticatedAtOrion(s10,gl1,pin) ; 113. GatewayTrustStateRead(s10,pt_conn,gc_s10) ; 114. TlsFingerprintResolved(s10,f1,p1) ; 115. ChannelAuthenticatedAtGateway(s10,f1,client) ; 116. ChallengeRequested(s10) ; 117. ChallengeIssued(g1,s10,c10,b1,p1) ; 118. ChallengeVerifiedByOrion(s10,c10,accepted) ; 119. RequestSent(s10,t10;c10,G1,1000,ml_kem,r10) ; 120. RequestReceived(s10,t10;r10) ; 121. GatewayTrustStateRead(s10,pt_request,gq10) ; 122. ChallengeConsumed(s10,c10,t10) ; 123. RequestChecksPassed(s10,t10,ranks_1_12) ; 124. RequestAccepted(g1,p1,s10,c10,t10,ml_kem;G1,1000,r10) ; 125. SlotReserved(p1,t10,9,10,none,ml_kem) ; 126. ResponseSigned(t10,ml_kem,60,86400;g1,c10,x10) ; 127. ResponseVerifiedByOrion(t10,refused,60;s10,c10,g1,x10) ; 128. OrionNegotiationStarted(pr1,connect,1;a_s12) ; 129. OrionTrustStateRead(pr1,pt_conn,on_s12;a_s12) ; 130. ChannelAuthenticatedAtOrion(s12,gl1,pin) ; 131. GatewayTrustStateRead(s12,pt_conn,gc_s12) ; 132. TlsFingerprintResolved(s12,f1,p1) ; 133. ChannelAuthenticatedAtGateway(s12,f1,client) ; 134. ChallengeRequested(s12) ; 135. ChallengeIssued(g1,s12,c12,b1,p1) ; 136. ChallengeVerifiedByOrion(s12,c12,accepted) ; 137. RequestSent(s12,t12;c12,G1,1000,ml_kem,r12) ; 138. RequestReceived(s12,t12;r12) ; 139. GatewayTrustStateRead(s12,pt_request,gq12) ; 140. ChallengeConsumed(s12,c12,t12) ; 141. RequestChecksPassed(s12,t12,ranks_1_12) ; 142. RequestAccepted(g1,p1,s12,c12,t12,ml_kem;G1,1000,r12) ; 143. SlotReserved(p1,t12,11,12,none,ml_kem) ; 144. ResponseSigned(t12,static_psk,30,0;g1,c12,x12) ; 145. ResponseVerifiedByOrion(t12,refused,30;s12,c12,g1,x12) |
| PT-PEER | ADV-PEER | IDE-02-P02, IDE-02-P03, IDE-02-P04, IDE-02-P05, IDE-02-P07, IDE-02-P08, IDE-02-P09, IDE-02-P10, IDE-02-P11, IDE-03-P01, IDE-04-P10, FIL-03-P04 | Un pair admis malveillant déclare la clé WireGuard d'un autre pair : refus. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. PeerAdmitted(p2,f5,pf5,1,hybrid,25,false) ; 111. GatewayTrustStateRead(s50,pt_conn,gc_s50) ; 112. TlsFingerprintResolved(s50,f5,p2) ; 113. ChannelAuthenticatedAtGateway(s50,f5,client) ; 114. ChallengeIssued(g1,s50,c50,b1,p2) ; 115. RequestReceived(s50,t50;r50) ; 116. RequestRejected(s50,wireguard_key,none,other_key) ; 117. QuicConnectionClosed(s50,gateway,rejected) |
| PT-TRUST | ADV-TRUST | IDE-01-P08, IDE-01-P09, IDE-02-P10, IDE-02-P11, IDE-03-P02, IDE-03-P03, IDE-03-P08, IDE-03-P09, IDE-03-P10, IDE-03-P12, IDE-03-P13, IDE-03-P15, IDE-03-P16 | Après des exécutions honnêtes et une rotation, une révocation est lue et la connexion suivante est refusée. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. TrustRevocationDecided(f1,1,0) ; 111. GatewayTrustStateRead(s6,pt_conn,gr6) |
| PT-FAULT | ADV-FAULT | IDE-02-P06, AUT-03-P09 | Commit perdu, rechargement refusé entre deux lectures de l'état. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. GatewayTrustStateRead(none,pt_reload_entry,re5) ; 111. GatewayTrustStateRead(none,pt_reload_failed,rf5) ; 112. NetworkConfigReloadFailed(rr5,pa5) |
| PT-CWG | ADV-C-WG | IDE-01-P13, IDE-02-P09 | La clé WireGuard du client est à l'adversaire : elle n'ouvre aucune connexion v5. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. SecretDisclosed(wg_key,p1,gen1,conn,1,pre) ; 111. AdversaryMessageInjected(quic,request,none) |
| PT-RELAY | ADV-C-TLS, ADV-G-TLS | AUT-01-P01, AUT-01-P02, AUT-01-P03, AUT-01-P04, AUT-01-P05, AUT-01-P06, AUT-01-P07, AUT-01-P08, AUT-01-P09, AUT-01-P19, AUT-02-P01, AUT-02-P02 | Relais : l'adversaire termine la connexion d'Orion et présente sa requête sur sa propre connexion à la gateway. | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. PeerAdmitted(p1,f1,pf1,1,hybrid,25,true) ; 37. NetworkConfigReloaded(rv1,none_removed,none_added,file) ; 38. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 39. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 40. NetworkConfigReloadFailed(rr1,pa1) ; 41. ChannelAuthenticatedAtOrion(s20,gl2,pin) ; 42. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 43. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 44. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 45. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 46. TlsFingerprintResolved(s3,f1,p1) ; 47. ChannelAuthenticatedAtGateway(s3,f1,client) ; 48. ChallengeRequested(s3) ; 49. ChallengeIssued(g1,s3,c3,b1,p1) ; 50. ChallengeVerifiedByOrion(s3,c3,accepted) ; 51. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 52. RequestReceived(s3,t3;r3) ; 53. GatewayTrustStateRead(s3,pt_request,gq3) ; 54. ChallengeConsumed(s3,c3,t3) ; 55. RequestChecksPassed(s3,t3,ranks_1_12) ; 56. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 57. SlotReserved(p1,t3,2,3,none,ml_kem) ; 58. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 59. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 60. OrionInstallCallIssued(t3,cid3) ; 61. OrionProfileInstalled(t3,cid3,false) ; 62. OrionPoseReferenceTaken(t3,never,v0) ; 63. HandshakeStarted(orion,g1,orion,3) ; 64. HandshakeCompleted(orion,g1,3) ; 65. HandshakeReadByOrion(t3,h3,ri3) ; 66. OrionHandshakeProofEvaluated(t3,accepted) ; 67. ConfirmationSent(t3,c3) ; 68. TimerExpired(commit_wait,orion,t3) ; 69. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 70. OrionNegotiationStarted(pr1,retry,2;a_n1) ; 71. ClientGenerationCommitted(p1,2,c1000) ; 72. ClientGenerationAdmissionActivated(p1,2,1) ; 73. OrionGenerationSwitched(pr1,2,a1) ; 74. OrionTrustStateUpdated(gateway,1,ls1) ; 75. OrionNegotiationStarted(pr1,connect,1;a_s4) ; 76. OrionTrustStateRead(pr1,pt_conn,on_s4;a_s4) ; 77. ChannelAuthenticatedAtOrion(s4,gl1,pin) ; 78. GatewayTrustStateRead(s4,pt_conn,gc_s4) ; 79. TlsFingerprintResolved(s4,f2,p1) ; 80. ChannelAuthenticatedAtGateway(s4,f2,client) ; 81. ChallengeRequested(s4) ; 82. ChallengeIssued(g1,s4,c4,b1,p1) ; 83. ChallengeVerifiedByOrion(s4,c4,accepted) ; 84. RequestSent(s4,t4;c4,G1,1000,ml_kem,r4) ; 85. RequestReceived(s4,t4;r4) ; 86. GatewayTrustStateRead(s4,pt_request,gq4) ; 87. ChallengeConsumed(s4,c4,t4) ; 88. RequestChecksPassed(s4,t4,ranks_1_12) ; 89. RequestAccepted(g1,p1,s4,c4,t4,ml_kem;G1,1000,r4) ; 90. SlotReserved(p1,t4,3,4,none,ml_kem) ; 91. ResponseSigned(t4,ml_kem,30,86400;g1,c4,x4) ; 92. ResponseVerifiedByOrion(t4,accepted,30;s4,c4,g1,x4) ; 93. OrionInstallCallIssued(t4,cid4) ; 94. OrionProfileInstalled(t4,cid4,false) ; 95. OrionPoseReferenceTaken(t4,never,v0) ; 96. HandshakeStarted(orion,g1,orion,4) ; 97. HandshakeCompleted(orion,g1,4) ; 98. HandshakeReadByOrion(t4,h4,ri4) ; 99. OrionHandshakeProofEvaluated(t4,accepted) ; 100. ConfirmationSent(t4,c4) ; 101. ConfirmationReceived(s4,t4) ; 102. ConfirmationAccepted(p1,t4,c4,4) ; 103. GatewayTrustStateRead(s4,pt_commit,gk4) ; 104. ClockRead(gateway,wall,w1000,commit_validity(s4)) ; 105. CommitSigned(p1,t4,c4,4,ml_kem;g1) ; 106. CommitVerifiedByOrion(t4,accepted;s4,c4,g1) ; 107. OrionDeclaredUp(t4) ; 108. OrionPoseReferenceTaken(t7,unknown,v0) ; 109. OrionHandshakeProofEvaluated(t7,refused) ; 110. SecretDisclosed(tls_key,p1,gen1,conn,1,pre) ; 111. SecretDisclosed(tls_key,g1,gen1,conn,1,pre) ; 112. OrionNegotiationStarted(pr1,connect,3;a_o11) ; 113. OrionTrustStateRead(pr1,pt_conn,on_o11;a_o11) ; 114. ChannelAuthenticatedAtOrion(o11,gl1,pin) ; 115. GatewayTrustStateRead(s11,pt_conn,gc_s11) ; 116. TlsFingerprintResolved(s11,f1,p1) ; 117. ChannelAuthenticatedAtGateway(s11,f1,client) ; 118. ChallengeRequested(o11) ; 119. ChallengeIssued(g1,s11,c11,b1,p1) ; 120. ChallengeVerifiedByOrion(o11,c11,accepted) ; 121. RequestSent(o11,t11;c11,G1,1000,ml_kem,r11) ; 122. AdversaryMessageInjected(quic,request,o11) ; 123. RequestReceived(s11,t11;r11) ; 124. GatewayTrustStateRead(s11,pt_request,gq11) ; 125. ChallengeConsumed(s11,c11,t11) ; 126. RequestChecksPassed(s11,t11,ranks_1_12) ; 127. RequestAccepted(g1,p1,s11,c11,t11,ml_kem;G1,1000,r11) ; 128. SlotReserved(p1,t11,10,11,none,ml_kem) ; 129. ResponseSigned(t11,ml_kem,30,86400;g1,c11,x11) ; 130. ResponseVerifiedByOrion(t11,accepted,30;o11,c11,g1,x11) ; 131. OrionInstallCallIssued(t11,cid11) ; 132. OrionProfileInstalled(t11,cid11,false) ; 133. OrionPoseReferenceTaken(t11,never,v0) ; 134. HandshakeStarted(orion,g1,orion,11) ; 135. HandshakeCompleted(orion,g1,11) ; 136. HandshakeReadByOrion(t11,h11,ri11) ; 137. OrionHandshakeProofEvaluated(t11,accepted) ; 138. ConfirmationSent(t11,c11) ; 139. ConfirmationReceived(s11,t11) ; 140. ConfirmationAccepted(p1,t11,c11,11) ; 141. GatewayTrustStateRead(s11,pt_commit,gk11) ; 142. ClockRead(gateway,wall,w1000,commit_validity(s11)) ; 143. CommitSigned(p1,t11,c11,11,ml_kem;g1) ; 144. CommitVerifiedByOrion(t11,accepted;o11,c11,g1) ; 145. OrionDeclaredUp(t11) |
<!-- END:profils -->

## Compromissions

Pour chaque fiche, les profils d'`adversary.yaml` (noyau et registre) sous lesquels l'énoncé reste revendiqué, et ceux sous lesquels il ne
l'est pas, avec la raison. Les natures Authentification, Accord et Accord injectif nomment les sept divulgations du catalogue : clé TLS du
client seule, ML-DSA seule, WireGuard seule, TLS plus ML-DSA, mélange de générations, gateway TLS seule, gateway ML-DSA seule.

<!-- BEGIN:compromis -->
| Fiche | Revendiqué sous | Non revendiqué sous |
| --- | --- | --- |
| IDE-01-P01 | ADV-NET (la configuration ne dépend d'aucune clé ; un attaquant réseau ne la change pas) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P02 | ADV-NET (la configuration ne dépend d'aucune clé) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P03 | ADV-NET (la configuration ne dépend d'aucune clé) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P04 | ADV-NET (la configuration ne dépend d'aucune clé) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P05 | ADV-C-TLS (l'adversaire détient la clé TLS : la chaîne est valable ; la fiche ne conclut rien sur la requête (IDE-02-P09)); ADV-C-MLDSA (avec la seule clé ML-DSA du client, aucune chaîne TLS n'est valable : l'énoncé tient); ADV-C-WG (la clé WireGuard n'ouvre aucune connexion QUIC : l'énoncé tient); ADV-G-TLS (la clé TLS de la gateway n'intervient pas dans la vérification du client); ADV-G-MLDSA (la clé de signature de la gateway n'intervient pas dans la vérification du client) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P06 | ADV-C-TLS (la clé TLS d'une identité révoquée ne rouvre pas de canal : revendiqué); ADV-C-MLDSA (aucun effet sur la chaîne TLS); ADV-C-WG (aucun effet sur la chaîne TLS); ADV-G-TLS (n'intervient pas); ADV-G-MLDSA (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P07 | ADV-G-TLS (avec la seule clé TLS de la gateway, le nom du profil reste celui de la feuille : revendiqué); ADV-G-MLDSA (n'intervient pas sur le nom); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P08 | ADV-G-TLS (l'ancienne clé TLS ne suffit pas : l'état l'écarte); ADV-G-MLDSA (n'intervient pas); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P09 | ADV-G-TLS (la clé de la feuille révoquée ne suffit pas); ADV-G-MLDSA (n'intervient pas); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P10 | ADV-G-TLS (une autre feuille de la même CA n'est pas l'épinglage : revendiqué); ADV-G-MLDSA (n'intervient pas); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P11 | ADV-C-TLS (sans effet sur la gateway servie); ADV-C-MLDSA (sans effet); ADV-C-WG (sans effet); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-C-TLS-MLDSA (sans effet sur l'identité de la gateway); ADV-C-GEN-MIX (sans effet sur l'identité de la gateway); ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P12 | ADV-C-TLS (sans effet); ADV-C-MLDSA (sans effet); ADV-C-WG (sans effet); ADV-G-MLDSA (aucune divulgation de la clé TLS de la gateway avant l'instant (garde datée)) | ADV-C-TLS-MLDSA (sans effet sur le canal côté Orion); ADV-C-GEN-MIX (sans effet sur le canal côté Orion); ADV-G-TLS (exclu par la garde datée sur SecretDisclosed(tls_key,gateway)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-01-P13 | ADV-G-TLS (sans effet sur le client); ADV-G-MLDSA (sans effet); ADV-C-WG (la clé WireGuard n'authentifie pas la connexion v5) | ADV-C-TLS-MLDSA (avec les deux clés, un canal s'ouvre : même renvoi); ADV-C-GEN-MIX (même renvoi); ADV-C-TLS (exclu par la garde datée sur SecretDisclosed(tls_key,p) : la clé TLS divulguée ouvre la connexion); ADV-C-MLDSA (p n'est plus honnête au sens de conventions.honnete); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P01 | ADV-C-TLS (un certificat non admis n'obtient pas de challenge : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P02 | ADV-PEER (un pair admis ne prend pas l'empreinte d'un autre : revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P03 | ADV-PEER (un pair admis ne prend pas la leaf PQ d'un autre : revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P04 | ADV-PEER (revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P05 | ADV-PEER (revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P06 | ADV-FAULT (revendiqué : un refus est atomique) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P07 | ADV-C-TLS (l'identité TLS détermine le pair : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-PEER (revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P08 | ADV-C-TLS (la clé TLS seule ne signe aucune requête : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-PEER (un pair admis ne déclare pas la clé d'un autre : revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P09 | ADV-C-TLS (la clé TLS seule n'obtient aucun commit (confirmation signée exigée : AUT-02-P01) : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (la clé WireGuard seule n'ouvre pas de connexion : revendiqué); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-PEER (un pair admis ne se fait pas signer un commit pour un autre pair : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du pair un commit est signable pour ce pair seulement ; la preuve par handshake est portée par ETAT-03); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P10 | ADV-PEER (un pair admis ne prend pas l'empreinte d'un autre : revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-02-P11 | ADV-PEER (un pair admis ne prend pas l'empreinte d'un autre : revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P01 | ADV-C-TLS (la clé TLS d'une génération avec la leaf PQ d'une autre est refusée : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (la clé d'une mauvaise génération ne prouve jamais pour la génération choisie : revendiqué); ADV-C-TLS-WG (sans clé ML-DSA aucune requête valable); ADV-C-MLDSA-WG (sans clé TLS du client aucune connexion) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P02 | ADV-C-TLS (la clé TLS d'une génération retirée n'ouvre plus de négociation : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (une clé retirée ne prouve pas pour la génération choisie) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P03 | ADV-C-TLS (la clé TLS d'une identité révoquée ne mène pas à une acceptation : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P04 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P05 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (revendiqué : la génération est relue au commit) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P06 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P07 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P08 | ADV-C-GEN-MIX (revendiqué : la bascule n'utilise pas une génération non engagée) | ADV-C-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-WG (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P09 | ADV-C-GEN-MIX (revendiqué : la propriété est locale à Orion); ADV-C-TLS (sans effet sur cet énoncé) | ADV-C-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-WG (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P10 | ADV-G-MLDSA (une feuille hors état est refusée : revendiqué); ADV-G-TLS (sans clé ML-DSA aucune réponse signée); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé); ADV-CA-PQ (tant que l'état de confiance lu reste authentique (garde datée : aucune divulgation de la clé de la CA-PQ avant l'instant) : la même clé signe les transitions) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P11 | ADV-G-TLS (sans clé ML-DSA aucune réponse signée); ADV-G-MLDSA (revendiqué); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P12 | ADV-G-TLS (la paire retirée n'est plus autorisée : revendiqué); ADV-G-MLDSA (revendiqué); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P13 | ADV-C-GEN-MIX (revendiqué : le choix est local à Orion) | ADV-C-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-WG (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P14 | ADV-G-TLS (revendiqué); ADV-G-MLDSA (revendiqué); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P15 | ADV-TRUST (revendiqué) | ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-03-P16 | ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P01 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P02 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P03 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P04 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P05 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P06 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P07 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P08 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P09 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P10 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué); ADV-CA-PQ (CA-PQ compromise : non revendiqué par cette fiche (IDE-04-P11 et IDE-03-P10 portent la revendication)); ADV-ISSUER-PQ (émetteur PQ délégué compromis : non revendiqué par cette fiche (IDE-04-P11)) |
| IDE-04-P11 | ADV-C-TLS (revendiqué : la clé TLS seule ne forge pas de certificat PQ admis); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-CA-PQ (revendiqué par comparaison à l'empreinte admise (profil du registre, sortie du noyau déclarée par exit_rule) : la clé de la CA-PQ ne suffit pas pour une requête acceptée); ADV-ISSUER-PQ (même raisonnement pour l'émetteur délégué (profil du registre)) | ADV-C-TLS-MLDSA (avec la clé ML-DSA du pair, la requête est celle du pair : l'empreinte est admise); ADV-C-GEN-MIX (ouvert : voir IDE-03-P01); ADV-CA-TLS (ancre TLS compromise (catalogue l. 101) : les affirmations fondées sur elle ne sont pas revendiquées); ADV-OOB (confirmation hors bande contrôlée (catalogue l. 101) : l'épinglage d'origine n'est pas revendiqué) |
| FIL-01-P01 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P02 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P03 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P04 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P05 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P06 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P07 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P08 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P10 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P11 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P12 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-GW-ALT (idem) | aucun |
| FIL-02-P01 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P02 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P03 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P04 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P05 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P06 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P07 | ADV-NET (propriété sur des constantes : aucune capacité adverse n'y entre) | aucun |
| FIL-02-P08 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P09 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P10 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P11 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-03-P01 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P02 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P03 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P04 | ADV-PEER (revendiqué); ADV-NET (revendiqué) | aucun |
| FIL-03-P05 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P06 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| AUT-01-P01 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P02 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P03 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P04 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P05 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P06 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P07 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P08 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P09 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P10 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P11 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P12 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P13 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P14 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P15 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P16 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P17 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P18 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P19 | ADV-C-TLS (seul : pas de relais (il ne termine pas la connexion d'Orion) ; cumulé à ADV-G-TLS : revendiqué); ADV-G-TLS (seul : pas de relais ; cumulé à ADV-C-TLS : revendiqué); ADV-C-MLDSA (sans effet); ADV-C-WG (sans effet); ADV-G-MLDSA (sans effet) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici); ADV-C-TLS+ADV-G-TLS (profil composé absent de adversary.yaml : cumul des deux clés TLS ; déclaré ici comme profil manquant, non ajouté au noyau (règle de sortie)) |
| AUT-01-P20 | ADV-C-TLS (fonction d'encodage : indépendante des clés); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| AUT-01-P21 | ADV-C-TLS (fonction d'encodage : indépendante des clés); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| AUT-01-P22 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-WG (idem); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-C-MLDSA (convention honnete : un poste dont la clé ML-DSA est divulguée n'émet aucun événement d'Orion, l'énoncé ne dit rien de lui); ADV-C-TLS-MLDSA (clés ML-DSA et TLS du client divulguées : avec la clé TLS de la gateway, la réponse vérifiée peut répondre à une autre requête (§17.3, D-211) ; la convention honnete ne restreint déjà l'énoncé qu'à un poste dont la clé ML-DSA n'est pas divulguée); ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-01-P23 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-02-P01 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P02 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P03 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P04 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P05 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P06 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P07 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-MLDSA (revendiqué : l'énoncé ne dépend que de la logique de la gateway); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | aucun |
| AUT-02-P08 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-02-P09 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-02-P10 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (garde datée de la formule : aucune divulgation de la clé ML-DSA de la gateway avant l'instant); ADV-G-MLDSA (garde datée de la formule : aucune divulgation de la clé TLS de la gateway avant l'instant) | ADV-G-TLS-MLDSA (exclu : les deux clés de la gateway sont divulguées, la garde datée est fausse) |
| AUT-02-P11 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-02-P12 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-MLDSA (revendiqué : l'énoncé ne dépend que de la logique de la gateway); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | aucun |
| AUT-03-P01 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P02 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P03 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P04 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P05 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P06 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P07 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P08 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P09 | ADV-FAULT (ouvert (adversary.yaml) : aucune mesure de la cible n'existe ; composant Cible ouvert sans mesure) | aucun |
| AUT-03-P10 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
<!-- END:compromis -->

## static_psk

<!-- BEGIN:static -->
| Fiche | Modes | static_psk |
| --- | --- | --- |
| IDE-01-P01 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P02 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P03 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P04 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P05 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P06 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P07 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P08 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P09 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P10 | ml_kem, static_psk | Énonçable en static_psk (le canal ne dépend pas du mode) ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| IDE-01-P11 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P12 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P13 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P01 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P02 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P03 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P04 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P05 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P06 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P07 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P08 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P09 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P10 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P11 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-03-P01 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P02 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P03 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P04 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P05 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P06 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P07 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P08 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P09 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P10 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P11 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P12 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P13 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P14 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P15 | ml_kem, static_psk | Énonçable en static_psk (l'état de confiance ne dépend pas du mode) ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| IDE-03-P16 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-04-P01 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P02 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P03 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P04 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P05 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P06 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P07 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P08 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P09 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P10 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-04-P11 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| FIL-01-P01 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P02 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P03 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P04 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P05 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P06 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P07 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P08 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P10 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P11 | ml_kem | Non énonçable en static_psk : aucune clé d'encapsulation n'y existe, NV-01 et NV-02 ne s'appliquent pas. |
| FIL-01-P12 | ml_kem | Non énonçable en static_psk : aucune décapsulation n'y existe, NV-01 et NV-02 ne s'appliquent pas. |
| FIL-02-P01 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P02 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P03 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P04 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P05 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P06 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P07 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P08 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P09 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P10 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P11 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P01 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P02 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P03 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P04 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P05 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P06 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P01 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P02 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P03 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P04 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P05 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P06 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P07 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P08 | ml_kem, static_psk | Énonçable en static_psk ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P09 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P10 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P11 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P12 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P13 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P14 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P15 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P16 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P17 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P18 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P19 | ml_kem, static_psk | Énonçable en static_psk ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P20 | ml_kem, static_psk | Énonçable en static_psk : f_req contient le matériel du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P21 | ml_kem, static_psk | Énonçable en static_psk : f_resp contient les champs du mode ; NV-02 : population possiblement vide. |
| AUT-01-P22 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P23 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-02-P01 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P02 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P03 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P04 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P05 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P06 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P07 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P08 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P09 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P10 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P11 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P12 | ml_kem, static_psk | Énonçable en static_psk ; NV-01, NV-02 : population possiblement vide. |
| AUT-03-P01 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P02 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P03 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P04 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P05 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P06 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P07 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P08 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P09 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P10 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
<!-- END:static -->

## Réexamens

D-12, D-42, D-55, D-55-contrat, D-47 et D-56 : ce que chacun change dans la lecture de l'entrée et la fiche qui porte la règle nouvelle.

<!-- BEGIN:reexamens -->
| Entrée | Objet | Lecture avant | Lecture retenue | Propriétés |
| --- | --- | --- | --- | --- |
| D-12 | Confiance du client relue au commit (IMP-17, IFC-02.c3) | IMP-17 et IFC-02.c3 lues comme un instantané unique des empreintes de confiance, sans relecture entre la requête et le commit. | La gateway relit la confiance du client avant le plancher et la signature du commit (§11.2 étape 4) : IDE-03-P05 à P07 et IDE-04-P10 énoncent sur l'instantané et l'horloge relus au point de contrôle, la requête jointe au commit par son challenge. | IDE-03-P05, IDE-03-P06, IDE-03-P07, IDE-04-P10 |
| D-42 | Paire TLS/PQ ciblée par Orion, état lu une fois par tentative | IMP-17 : l'instant de lecture de l'état de confiance d'Orion pendant une transaction n'est pas précisé. | §13 étape 7 : la feuille PQ de la réponse est la visée, appariée à la feuille TLS de la connexion dans une paire autorisée par l'état de confiance lu pour la tentative qui a ouvert la connexion (att). Le contrat n'exige pas de relecture à la vérification et events.yaml ne dit pas quel état est lu si le profil change : aucune relecture n'est exigée et aucun écart n'est annoncé. | IDE-03-P10, IDE-03-P11, IDE-03-P12, IDE-03-P13, IDE-03-P14, IDE-03-P16 |
| D-55 | Racines TLS prises de l'état de confiance | L'épinglage d'Orion lu comme celui de l'enrôlement avec repli possible. | Avec un état de confiance, les racines TLS viennent de cet état (feuille active, suivante dès activation) et jamais du certificat d'enrôlement ; un état révoqué ou illisible refuse (§3.3). Énoncé par IDE-01-P08 et P09. | IDE-01-P08, IDE-01-P09, IDE-03-P12 |
| D-55-contrat | Profil sans état de confiance | Non distingué du profil avec état de confiance. | Un profil sans bloc d'état se vérifie contre son seul épinglage d'enrôlement et ne peut pas pivoter (IDE-01-P10) ; les énoncés qui lisent un état (IDE-03-P10, P12, P13, P14) sont gardés par has_trust_state. | IDE-01-P10 |
| D-47 | A-V4-17 : le délai de 5 s du commit (population d'AMB-89) | La disposition A-V4-17 avait la relation « absent » : le tableau du §4.5 n'avait pas de ligne pour l'attente du commit par Orion. | Le §4.5 porte maintenant la ligne : la relation « absent » tombe. AUT-03-P07 (aucune fin déclarée) et P08 (aucune nouvelle tentative sans échec enregistré) sont des énoncés de sûreté ; la valeur de 5 s et la vivacité ne sont pas énoncées. | AUT-03-P06, AUT-03-P07, AUT-03-P08 |
| D-56 | Référence de handshake établie à la pose (§11.2) | AMB-05 : même observation des deux côtés, référence d'Orion non spécifiée. | La référence d'Orion est établie à la pose (« jamais » pour un pair recréé, sinon lue juste après) ; une référence inconnue fait échouer la preuve. AUT-03-P03 (référence jamais inconnue), P04 (une lecture strictement plus récente avant la preuve), P05 (inconnue refuse), P10 (handshake du candidat). | AUT-03-P03, AUT-03-P04, AUT-03-P05, AUT-03-P10 |
<!-- END:reexamens -->

## Groupes de lemmes

Les fiches gardent leurs identifiants ; les lots de preuve écrivent un lemme par groupe. Les recoupements avec PROP-FRA sont dits dans les limites.

<!-- BEGIN:groupes -->
| Porteur | Groupe | Statut | Propriétés | Note |
| --- | --- | --- | --- | --- |
| TAM-02 | identité et admission | groupe | IDE-02-P01, IDE-02-P07, IDE-02-P08, IDE-02-P09, IDE-03-P01, IDE-03-P05, IDE-04-P05, IDE-01-P11 | IDE-04-P05 est une propriété de fonction : elle contraint le prédicat de certificat du modèle. |
| TAM-03 | exécutabilité | groupe | AUT-01-E01, AUT-01-E02 | Un accord nominal, puis le relais. |
| TAM-04 | accord injectif côté gateway | groupe | AUT-01-P01, AUT-01-P02, AUT-01-P03, AUT-01-P04, AUT-01-P05, AUT-01-P06, AUT-01-P07, AUT-01-P08, AUT-01-P09 | Un seul lemme : la même RequestSent pour tous les champs. Recoupements avec PROP-FRA : voir limites. |
| TAM-04 | accord côté Orion | groupe | AUT-01-P10, AUT-01-P11, AUT-01-P12, AUT-01-P13, AUT-01-P14, AUT-01-P15, AUT-01-P16, AUT-01-P17, AUT-01-P18, AUT-01-P22, AUT-01-P23 | Un seul lemme ; P22 porte l'acceptation de la requête, P23 gateway_nonce. |
| TAM-04 | confirmation et commit | groupe | AUT-02-P01, AUT-02-P02, AUT-02-P03, AUT-02-P08, AUT-02-P09, AUT-02-P10 | FRA-03-P02 et FRA-03-P04 recoupent P01, P02, P08, P09. |
| TAM-02 | exécutabilité | separe | IDE-01-E01, IDE-01-E02, IDE-01-E03, IDE-02-E01, IDE-02-E03, IDE-02-E04, IDE-03-E01, IDE-03-E02, IDE-03-E03, IDE-03-E04, IDE-03-E05, IDE-04-E01, IDE-04-E02, IDE-04-E03 | Un lemme exists-trace par fiche, à établir avant les lemmes universels. |
| TAM-02 | canal côté gateway | groupe | IDE-01-P05, IDE-01-P06 | Un lemme : la même lecture à l'ouverture. |
| TAM-02 | canal côté Orion | separe | IDE-01-P07, IDE-01-P08, IDE-01-P09, IDE-01-P10, IDE-01-P12 | Lemmes séparés : gardes différentes (état présent, absent, clé TLS divulguée). |
| TAM-02 | canal ouvert par le client | separe | IDE-01-P13 | Lemme séparé. |
| TAM-02 | certificat PQ de gateway | separe | IDE-03-P10, IDE-03-P11 | Deux lemmes : autorisation par le dernier état lu, et égalité avec la cible. |
| TAM-02 | certificat PQ | separe | IDE-04-P04, IDE-04-P10, IDE-04-P11 | P04 contraint le prédicat du modèle ; P10 et P11 sont des lemmes. |
| TAM-03 | accord sur la dérivation | separe | AUT-01-P03, AUT-01-P13, AUT-01-P23 | Entrées de la dérivation : keymat, kct, gateway_nonce ; lemmes établis ici puis repris par TAM-04. |
| TAM-03 | accord complet | differee | AUT-01-P01, AUT-01-P02, AUT-01-P04, AUT-01-P05, AUT-01-P06, AUT-01-P07, AUT-01-P08, AUT-01-P09, AUT-01-P10, AUT-01-P11, AUT-01-P12, AUT-01-P14, AUT-01-P15, AUT-01-P16, AUT-01-P17, AUT-01-P18, AUT-01-P19, AUT-01-P22 | TAM-03 porte la négociation atteignable et la dérivation ; l'accord injectif complet est prouvé par TAM-04. |
| TAM-04 | exécutabilité | separe | AUT-01-E01, AUT-01-E02, AUT-02-E01, AUT-02-E02 | Exists-trace : non-vacuité des accords ; AUT-01-E02 est la trace du relais. |
| TAM-04 | accord à travers le relais | separe | AUT-01-P19 | Portée à deux gateways : lemme séparé. |
| TAM-04 | ordre et génération du slot | separe | AUT-02-P05, AUT-02-P06, AUT-02-P07, AUT-02-P12 | Lemmes séparés. |
| TAM-04 | domaines de signature | redondante | AUT-02-P04, AUT-02-P11 | Vraies par construction dans un modèle à contexte de signature : redondantes avec FIL-02-P01 et P07, non comptées comme résultats. |
<!-- END:groupes -->

## Cas de non-régression des énoncés

Chaque ligne rejoue une trace de la relecture : l'ancien énoncé (commit f9166513, remis aux formes d'événements courantes, ⊥ écrit 0 = 1) et le nouveau
sont évalués par l'évaluateur fini. Pour les cas des rondes 3 et 4, l'ancien texte est l'énoncé écarté que nomme la colonne « Constat » ;
les cas REG-R4a à REG-R4e rejouent, pour chacune des six fiches qui lisent l'état d'Orion, deux connexions d'une même tentative, une tentative
qui lit un état défavorable, un instantané d'une tentative précédente réutilisé, deux tentatives concurrentes du même profil et une lecture
faite après l'événement. Les cas REG-R5a à REG-R5h rejouent AUT-03-P08 sous une reconnexion ou une réparation concurrente, sous une boucle qui
réessaie ou renouvelle sans échec enregistré, et avec un échec mal placé ou d'un autre numéro.

<!-- BEGIN:regressions -->
| Cas | Constat | Fiche | Ancien énoncé | Nouvel énoncé | Ancien texte | Trace |
| --- | --- | --- | --- | --- | --- | --- |
| REG-C1a | C-1 | AUT-03-P04 | faux | vrai | ∀ t,k,rv,hv,ri,i,r,h. OrionHandshakeProofEvaluated(t,accepted)@i ∧ OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ⇒ r < h ∧ h < i ∧ newer(hv,rv,k) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeReadByOrion(t1,h0,ri0) ; 25. HandshakeStarted(orion,g1,orion,1) ; 26. HandshakeCompleted(orion,g1,1) ; 27. HandshakeReadByOrion(t1,h1,ri1) ; 28. OrionHandshakeProofEvaluated(t1,accepted) ; 29. ConfirmationSent(t1,c1) ; 30. ConfirmationReceived(s1,t1) ; 31. ConfirmationAccepted(p1,t1,c1,1) ; 32. GatewayTrustStateRead(s1,pt_commit,gk1) ; 33. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 34. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 35. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 36. OrionDeclaredUp(t1) |
| REG-C1b | C-1 | AUT-03-P04 | vrai | faux | ∀ t,k,rv,hv,ri,i,r,h. OrionHandshakeProofEvaluated(t,accepted)@i ∧ OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ⇒ r < h ∧ h < i ∧ newer(hv,rv,k) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) |
| REG-C2 | C-2 | IDE-03-P07 | faux | vrai | ∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,fp,sd,i,k,j,e,x,j2. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ∧ (TrustRevocationDecided(fp,e,x)@j2 ∨ TrustRevocationDecided(cfp(req),e,x)@j2) ∧ j2 < i ∧ x ≤ τ(i) ⇒ 0 = 1 | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. TrustRevocationDecided(f1,1,0) ; 34. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 35. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 36. OrionDeclaredUp(t1) |
| REG-C3 | C-3 | retirée (énoncé dans le cas) | faux | vrai | ∀ p,t,gb,ga,prev,m,i,s,r. SlotReserved(p,t,gb,ga,prev,m)@i ∧ RequestReceived(s,t;_)@r ⇒ ∃ j. RequestChecksPassed(s,t,ranks_1_12)@j ∧ r < j ∧ j < i | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. RequestReceived(s1,t1;r1) |
| REG-C4a | C-4 | IDE-01-P12 | faux | vrai | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ ∃ fp,sd,j. ChannelAuthenticatedAtGateway(s,fp,sd)@j ∧ gw_of(s) = gw(prof(s)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s8) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s8;a_s8) ; 5. ChannelAuthenticatedAtOrion(s8,gl1,pin) ; 6. NetworkDeliveryFault(quic,client_flight,lost) |
| REG-C4b | C-4 | AUT-03-P08 | faux | vrai | ∀ t,i. TimerExpired(commit_wait,orion,t)@i ⇒ ∃ pr,n,cause,psk,f. NegotiationAttemptFailed(pr,n,cause,psk)@f ∧ i < f | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s3) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s3;a_s3) ; 5. ChannelAuthenticatedAtOrion(s3,gl1,pin) ; 6. GatewayTrustStateRead(s3,pt_conn,gc_s3) ; 7. TlsFingerprintResolved(s3,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s3,f1,client) ; 9. ChallengeRequested(s3) ; 10. ChallengeIssued(g1,s3,c3,b1,p1) ; 11. ChallengeVerifiedByOrion(s3,c3,accepted) ; 12. RequestSent(s3,t3;c3,G1,1000,ml_kem,r3) ; 13. RequestReceived(s3,t3;r3) ; 14. GatewayTrustStateRead(s3,pt_request,gq3) ; 15. ChallengeConsumed(s3,c3,t3) ; 16. RequestChecksPassed(s3,t3,ranks_1_12) ; 17. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1000,r3) ; 18. SlotReserved(p1,t3,2,3,none,ml_kem) ; 19. ResponseSigned(t3,ml_kem,30,86400;g1,c3,x3) ; 20. ResponseVerifiedByOrion(t3,accepted,30;s3,c3,g1,x3) ; 21. OrionInstallCallIssued(t3,cid3) ; 22. OrionProfileInstalled(t3,cid3,false) ; 23. OrionPoseReferenceTaken(t3,never,v0) ; 24. HandshakeStarted(orion,g1,orion,3) ; 25. HandshakeCompleted(orion,g1,3) ; 26. HandshakeReadByOrion(t3,h3,ri3) ; 27. OrionHandshakeProofEvaluated(t3,accepted) ; 28. ConfirmationSent(t3,c3) ; 29. TimerExpired(commit_wait,orion,t3) |
| REG-I1 | I-1 | IDE-03-P05 | faux | vrai | ∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ ∃ l,snap. GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < l ∧ l < i ∧ client_trusted(snap,p,fp,cfp(req)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) ; 36. GatewayTrustStateRead(s9,pt_conn,gc_s9) ; 37. TlsFingerprintResolved(s9,f1,p1) ; 38. ChannelAuthenticatedAtGateway(s9,f1,client) ; 39. RequestAccepted(g1,p1,s9,c9,t1,ml_kem;G1,1000,r1) |
| REG-R4a-IDE-01-P08 | C-R2-1 : deux connexions d'une même tentative, la première refusée, la seconde acceptée (énoncé de la ronde 3 faux) | IDE-01-P08 | faux | vrai | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;s)@j ∧ j < i ∧ tls_root(snap,gfp) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1) |
| REG-R4b-IDE-01-P08 | C-R2-1 : la tentative lit un état défavorable et l'événement a lieu (implémentation fautive) | IDE-01-P08 | faux | faux | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;_)@j ∧ j < i ∧ tls_root(snap,gfp) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,bad;a1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4c-IDE-01-P08 | C-R2-1 : instantané d'une tentative précédente réutilisé, aucune lecture dans la tentative (énoncé sans lien de tentative vrai à tort) | IDE-01-P08 | vrai | faux | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;_)@j ∧ j < i ∧ tls_root(snap,gfp) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationStarted(pr1,retry,2;a2) ; 7. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 8. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s1,f1,client) ; 11. ChallengeRequested(s1) ; 12. ChallengeIssued(g1,s1,c1,b1,p1) ; 13. ChallengeVerifiedByOrion(s1,c1,accepted) ; 14. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 15. RequestReceived(s1,t1;r1) ; 16. GatewayTrustStateRead(s1,pt_request,gq1) ; 17. ChallengeConsumed(s1,c1,t1) ; 18. RequestChecksPassed(s1,t1,ranks_1_12) ; 19. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 20. SlotReserved(p1,t1,0,1,none,ml_kem) ; 21. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 22. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 23. OrionInstallCallIssued(t1,cid1) ; 24. OrionProfileInstalled(t1,cid1,false) ; 25. OrionPoseReferenceTaken(t1,never,v0) ; 26. HandshakeStarted(orion,g1,orion,1) ; 27. HandshakeCompleted(orion,g1,1) ; 28. HandshakeReadByOrion(t1,h1,ri1) ; 29. OrionHandshakeProofEvaluated(t1,accepted) ; 30. ConfirmationSent(t1,c1) ; 31. ConfirmationReceived(s1,t1) ; 32. ConfirmationAccepted(p1,t1,c1,1) ; 33. GatewayTrustStateRead(s1,pt_commit,gk1) ; 34. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 35. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 36. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 37. OrionDeclaredUp(t1) |
| REG-R4d-IDE-01-P08 | C-R2-1 : deux tentatives concurrentes du même profil, la seconde lit un état défavorable (énoncé « dernier début du profil » faux) | IDE-01-P08 | faux | vrai | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ r,n,kk,j,pt,snap. OrionNegotiationStarted(prof(s),r,n;_)@kk ∧ kk < i ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(prof(s),r2,n2;_)@k2 ∧ kk < k2 ∧ k2 < i) ∧ OrionTrustStateRead(prof(s),pt,snap;_)@j ∧ kk < j ∧ j < i ∧ tls_root(snap,gfp) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. OrionTrustStateUpdated(gateway,2,ls2) ; 6. OrionNegotiationStarted(pr1,connect,1;a2) ; 7. OrionTrustStateRead(pr1,pt_conn,bad;a2) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R4a-IDE-01-P09 | C-R2-1 : deux connexions d'une même tentative, la première refusée, la seconde acceptée (énoncé de la ronde 3 faux) | IDE-01-P09 | faux | vrai | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;s)@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1) |
| REG-R4b-IDE-01-P09 | C-R2-1 : la tentative lit un état défavorable et l'événement a lieu (implémentation fautive) | IDE-01-P09 | faux | faux | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;_)@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,bad;a1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4c-IDE-01-P09 | C-R2-1 : instantané d'une tentative précédente réutilisé, aucune lecture dans la tentative (énoncé sans lien de tentative vrai à tort) | IDE-01-P09 | vrai | faux | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;_)@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationStarted(pr1,retry,2;a2) ; 7. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 8. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s1,f1,client) ; 11. ChallengeRequested(s1) ; 12. ChallengeIssued(g1,s1,c1,b1,p1) ; 13. ChallengeVerifiedByOrion(s1,c1,accepted) ; 14. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 15. RequestReceived(s1,t1;r1) ; 16. GatewayTrustStateRead(s1,pt_request,gq1) ; 17. ChallengeConsumed(s1,c1,t1) ; 18. RequestChecksPassed(s1,t1,ranks_1_12) ; 19. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 20. SlotReserved(p1,t1,0,1,none,ml_kem) ; 21. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 22. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 23. OrionInstallCallIssued(t1,cid1) ; 24. OrionProfileInstalled(t1,cid1,false) ; 25. OrionPoseReferenceTaken(t1,never,v0) ; 26. HandshakeStarted(orion,g1,orion,1) ; 27. HandshakeCompleted(orion,g1,1) ; 28. HandshakeReadByOrion(t1,h1,ri1) ; 29. OrionHandshakeProofEvaluated(t1,accepted) ; 30. ConfirmationSent(t1,c1) ; 31. ConfirmationReceived(s1,t1) ; 32. ConfirmationAccepted(p1,t1,c1,1) ; 33. GatewayTrustStateRead(s1,pt_commit,gk1) ; 34. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 35. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 36. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 37. OrionDeclaredUp(t1) |
| REG-R4d-IDE-01-P09 | C-R2-1 : deux tentatives concurrentes du même profil, la seconde lit un état défavorable (énoncé « dernier début du profil » faux) | IDE-01-P09 | faux | vrai | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ r,n,kk,j,pt,snap. OrionNegotiationStarted(prof(s),r,n;_)@kk ∧ kk < i ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(prof(s),r2,n2;_)@k2 ∧ kk < k2 ∧ k2 < i) ∧ OrionTrustStateRead(prof(s),pt,snap;_)@j ∧ kk < j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. OrionTrustStateUpdated(gateway,2,ls2) ; 6. OrionNegotiationStarted(pr1,connect,1;a2) ; 7. OrionTrustStateRead(pr1,pt_conn,bad;a2) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R4a-IDE-03-P10 | C-R2-1 : deux connexions d'une même tentative, la première refusée, la seconde acceptée (énoncé de la ronde 3 faux) | IDE-03-P10 | faux | vrai | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1) |
| REG-R4b-IDE-03-P10 | C-R2-1 : la tentative lit un état défavorable et l'événement a lieu (implémentation fautive) | IDE-03-P10 | faux | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,bad;a1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4c-IDE-03-P10 | C-R2-1 : instantané d'une tentative précédente réutilisé, aucune lecture dans la tentative (énoncé sans lien de tentative vrai à tort) | IDE-03-P10 | vrai | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationStarted(pr1,retry,2;a2) ; 7. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 8. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s1,f1,client) ; 11. ChallengeRequested(s1) ; 12. ChallengeIssued(g1,s1,c1,b1,p1) ; 13. ChallengeVerifiedByOrion(s1,c1,accepted) ; 14. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 15. RequestReceived(s1,t1;r1) ; 16. GatewayTrustStateRead(s1,pt_request,gq1) ; 17. ChallengeConsumed(s1,c1,t1) ; 18. RequestChecksPassed(s1,t1,ranks_1_12) ; 19. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 20. SlotReserved(p1,t1,0,1,none,ml_kem) ; 21. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 22. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 23. OrionInstallCallIssued(t1,cid1) ; 24. OrionProfileInstalled(t1,cid1,false) ; 25. OrionPoseReferenceTaken(t1,never,v0) ; 26. HandshakeStarted(orion,g1,orion,1) ; 27. HandshakeCompleted(orion,g1,1) ; 28. HandshakeReadByOrion(t1,h1,ri1) ; 29. OrionHandshakeProofEvaluated(t1,accepted) ; 30. ConfirmationSent(t1,c1) ; 31. ConfirmationReceived(s1,t1) ; 32. ConfirmationAccepted(p1,t1,c1,1) ; 33. GatewayTrustStateRead(s1,pt_commit,gk1) ; 34. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 35. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 36. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 37. OrionDeclaredUp(t1) |
| REG-R4d-IDE-03-P10 | C-R2-1 : deux tentatives concurrentes du même profil, la seconde lit un état défavorable (énoncé « dernier début du profil » faux) | IDE-03-P10 | faux | vrai | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ r,n,kk,j,pt,snap. OrionNegotiationStarted(prof(s0),r,n;_)@kk ∧ kk < i ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(prof(s0),r2,n2;_)@k2 ∧ kk < k2 ∧ k2 < i) ∧ OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ kk < j ∧ j < i ∧ leaf_authorised(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. OrionTrustStateUpdated(gateway,2,ls2) ; 6. OrionNegotiationStarted(pr1,connect,1;a2) ; 7. OrionTrustStateRead(pr1,pt_conn,bad;a2) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R4a-IDE-03-P12 | C-R2-1 : deux connexions d'une même tentative, la première refusée, la seconde acceptée (énoncé de la ronde 3 faux) | IDE-03-P12 | faux | vrai | ∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1) |
| REG-R4b-IDE-03-P12 | C-R2-1 : la tentative lit un état défavorable et l'événement a lieu (implémentation fautive) | IDE-03-P12 | faux | faux | ∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,bad;a1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4c-IDE-03-P12 | C-R2-1 : instantané d'une tentative précédente réutilisé, aucune lecture dans la tentative (énoncé sans lien de tentative vrai à tort) | IDE-03-P12 | vrai | faux | ∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationStarted(pr1,retry,2;a2) ; 7. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 8. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s1,f1,client) ; 11. ChallengeRequested(s1) ; 12. ChallengeIssued(g1,s1,c1,b1,p1) ; 13. ChallengeVerifiedByOrion(s1,c1,accepted) ; 14. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 15. RequestReceived(s1,t1;r1) ; 16. GatewayTrustStateRead(s1,pt_request,gq1) ; 17. ChallengeConsumed(s1,c1,t1) ; 18. RequestChecksPassed(s1,t1,ranks_1_12) ; 19. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 20. SlotReserved(p1,t1,0,1,none,ml_kem) ; 21. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 22. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 23. OrionInstallCallIssued(t1,cid1) ; 24. OrionProfileInstalled(t1,cid1,false) ; 25. OrionPoseReferenceTaken(t1,never,v0) ; 26. HandshakeStarted(orion,g1,orion,1) ; 27. HandshakeCompleted(orion,g1,1) ; 28. HandshakeReadByOrion(t1,h1,ri1) ; 29. OrionHandshakeProofEvaluated(t1,accepted) ; 30. ConfirmationSent(t1,c1) ; 31. ConfirmationReceived(s1,t1) ; 32. ConfirmationAccepted(p1,t1,c1,1) ; 33. GatewayTrustStateRead(s1,pt_commit,gk1) ; 34. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 35. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 36. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 37. OrionDeclaredUp(t1) |
| REG-R4d-IDE-03-P12 | C-R2-1 : deux tentatives concurrentes du même profil, la seconde lit un état défavorable (énoncé « dernier début du profil » faux) | IDE-03-P12 | faux | vrai | ∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ r,n,kk,j,pt,snap. OrionNegotiationStarted(prof(s0),r,n;_)@kk ∧ kk < i ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(prof(s0),r2,n2;_)@k2 ∧ kk < k2 ∧ k2 < i) ∧ OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ kk < j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. OrionTrustStateUpdated(gateway,2,ls2) ; 6. OrionNegotiationStarted(pr1,connect,1;a2) ; 7. OrionTrustStateRead(pr1,pt_conn,bad;a2) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R4a-IDE-03-P13 | C-R2-1 : deux connexions d'une même tentative, la première refusée, la seconde acceptée (énoncé de la ronde 3 faux) | IDE-03-P13 | faux | vrai | ∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1) |
| REG-R4b-IDE-03-P13 | C-R2-1 : la tentative lit un état défavorable et l'événement a lieu (implémentation fautive) | IDE-03-P13 | faux | faux | ∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,bad;a1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4c-IDE-03-P13 | C-R2-1 : instantané d'une tentative précédente réutilisé, aucune lecture dans la tentative (énoncé sans lien de tentative vrai à tort) | IDE-03-P13 | vrai | faux | ∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationStarted(pr1,retry,2;a2) ; 7. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 8. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s1,f1,client) ; 11. ChallengeRequested(s1) ; 12. ChallengeIssued(g1,s1,c1,b1,p1) ; 13. ChallengeVerifiedByOrion(s1,c1,accepted) ; 14. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 15. RequestReceived(s1,t1;r1) ; 16. GatewayTrustStateRead(s1,pt_request,gq1) ; 17. ChallengeConsumed(s1,c1,t1) ; 18. RequestChecksPassed(s1,t1,ranks_1_12) ; 19. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 20. SlotReserved(p1,t1,0,1,none,ml_kem) ; 21. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 22. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 23. OrionInstallCallIssued(t1,cid1) ; 24. OrionProfileInstalled(t1,cid1,false) ; 25. OrionPoseReferenceTaken(t1,never,v0) ; 26. HandshakeStarted(orion,g1,orion,1) ; 27. HandshakeCompleted(orion,g1,1) ; 28. HandshakeReadByOrion(t1,h1,ri1) ; 29. OrionHandshakeProofEvaluated(t1,accepted) ; 30. ConfirmationSent(t1,c1) ; 31. ConfirmationReceived(s1,t1) ; 32. ConfirmationAccepted(p1,t1,c1,1) ; 33. GatewayTrustStateRead(s1,pt_commit,gk1) ; 34. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 35. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 36. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 37. OrionDeclaredUp(t1) |
| REG-R4d-IDE-03-P13 | C-R2-1 : deux tentatives concurrentes du même profil, la seconde lit un état défavorable (énoncé « dernier début du profil » faux) | IDE-03-P13 | faux | vrai | ∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ r,n,kk,j,pt,snap. OrionNegotiationStarted(prof(s0),r,n;_)@kk ∧ kk < i ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(prof(s0),r2,n2;_)@k2 ∧ kk < k2 ∧ k2 < i) ∧ OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ kk < j ∧ j < i ∧ pq_target(snap,gfp,pqfp_of(tgt0)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. OrionTrustStateUpdated(gateway,2,ls2) ; 6. OrionNegotiationStarted(pr1,connect,1;a2) ; 7. OrionTrustStateRead(pr1,pt_conn,bad;a2) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R4a-IDE-03-P14 | C-R2-1 : deux connexions d'une même tentative, la première refusée, la seconde acceptée (énoncé de la ronde 3 faux) | IDE-03-P14 | faux | vrai | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;s0)@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. ChannelAuthenticatedAtOrion(s2,gl1,pin) ; 6. GatewayTrustStateRead(s2,pt_conn,gc_s2) ; 7. TlsFingerprintResolved(s2,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. ChallengeRequested(s2) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. ChallengeVerifiedByOrion(s2,c2,accepted) ; 12. RequestSent(s2,t2;c2,G2,1000,ml_kem,r2) ; 13. RequestReceived(s2,t2;r2) ; 14. ChallengeConsumed(s2,c2,t2) ; 15. RequestRejected(s2,target,none,other_gateway) ; 16. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 17. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 18. TlsFingerprintResolved(s1,f1,p1) ; 19. ChannelAuthenticatedAtGateway(s1,f1,client) ; 20. ChallengeRequested(s1) ; 21. ChallengeIssued(g1,s1,c1,b1,p1) ; 22. ChallengeVerifiedByOrion(s1,c1,accepted) ; 23. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 24. RequestReceived(s1,t1;r1) ; 25. GatewayTrustStateRead(s1,pt_request,gq1) ; 26. ChallengeConsumed(s1,c1,t1) ; 27. RequestChecksPassed(s1,t1,ranks_1_12) ; 28. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 29. SlotReserved(p1,t1,0,1,none,ml_kem) ; 30. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 31. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 32. OrionInstallCallIssued(t1,cid1) ; 33. OrionProfileInstalled(t1,cid1,false) ; 34. OrionPoseReferenceTaken(t1,never,v0) ; 35. HandshakeStarted(orion,g1,orion,1) ; 36. HandshakeCompleted(orion,g1,1) ; 37. HandshakeReadByOrion(t1,h1,ri1) ; 38. OrionHandshakeProofEvaluated(t1,accepted) ; 39. ConfirmationSent(t1,c1) ; 40. ConfirmationReceived(s1,t1) ; 41. ConfirmationAccepted(p1,t1,c1,1) ; 42. GatewayTrustStateRead(s1,pt_commit,gk1) ; 43. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 44. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 45. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 46. OrionDeclaredUp(t1) ; 47. TrustGenerationRetired(gateway,gen1,900) ; 48. OrionTrustStateUpdated(gateway,1,ls1) |
| REG-R4b-IDE-03-P14 | C-R2-1 : la tentative lit un état défavorable et l'événement a lieu (implémentation fautive) | IDE-03-P14 | faux | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,bad;a1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4c-IDE-03-P14 | C-R2-1 : instantané d'une tentative précédente réutilisé, aucune lecture dans la tentative (énoncé sans lien de tentative vrai à tort) | IDE-03-P14 | vrai | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationStarted(pr1,retry,2;a2) ; 7. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 8. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChannelAuthenticatedAtGateway(s1,f1,client) ; 11. ChallengeRequested(s1) ; 12. ChallengeIssued(g1,s1,c1,b1,p1) ; 13. ChallengeVerifiedByOrion(s1,c1,accepted) ; 14. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 15. RequestReceived(s1,t1;r1) ; 16. GatewayTrustStateRead(s1,pt_request,gq1) ; 17. ChallengeConsumed(s1,c1,t1) ; 18. RequestChecksPassed(s1,t1,ranks_1_12) ; 19. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 20. SlotReserved(p1,t1,0,1,none,ml_kem) ; 21. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 22. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 23. OrionInstallCallIssued(t1,cid1) ; 24. OrionProfileInstalled(t1,cid1,false) ; 25. OrionPoseReferenceTaken(t1,never,v0) ; 26. HandshakeStarted(orion,g1,orion,1) ; 27. HandshakeCompleted(orion,g1,1) ; 28. HandshakeReadByOrion(t1,h1,ri1) ; 29. OrionHandshakeProofEvaluated(t1,accepted) ; 30. ConfirmationSent(t1,c1) ; 31. ConfirmationReceived(s1,t1) ; 32. ConfirmationAccepted(p1,t1,c1,1) ; 33. GatewayTrustStateRead(s1,pt_commit,gk1) ; 34. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 35. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 36. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 37. OrionDeclaredUp(t1) |
| REG-R4d-IDE-03-P14 | C-R2-1 : deux tentatives concurrentes du même profil, la seconde lit un état défavorable (énoncé « dernier début du profil » faux) | IDE-03-P14 | faux | vrai | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ r,n,kk,j,pt,snap. OrionNegotiationStarted(prof(s0),r,n;_)@kk ∧ kk < i ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(prof(s0),r2,n2;_)@k2 ∧ kk < k2 ∧ k2 < i) ∧ OrionTrustStateRead(prof(s0),pt,snap;_)@j ∧ kk < j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. OrionTrustStateUpdated(gateway,2,ls2) ; 6. OrionNegotiationStarted(pr1,connect,1;a2) ; 7. OrionTrustStateRead(pr1,pt_conn,bad;a2) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R4e-IDE-01-P08 | C-R2-1 : la seule lecture de la tentative suit l'événement (énoncé sans ordre vrai à tort) | IDE-01-P08 | vrai | faux | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;att(s))@j ∧ tls_root(snap,gfp) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 5. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 6. TlsFingerprintResolved(s1,f1,p1) ; 7. ChannelAuthenticatedAtGateway(s1,f1,client) ; 8. ChallengeRequested(s1) ; 9. ChallengeIssued(g1,s1,c1,b1,p1) ; 10. ChallengeVerifiedByOrion(s1,c1,accepted) ; 11. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 12. RequestReceived(s1,t1;r1) ; 13. GatewayTrustStateRead(s1,pt_request,gq1) ; 14. ChallengeConsumed(s1,c1,t1) ; 15. RequestChecksPassed(s1,t1,ranks_1_12) ; 16. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 17. SlotReserved(p1,t1,0,1,none,ml_kem) ; 18. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 19. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 20. OrionInstallCallIssued(t1,cid1) ; 21. OrionProfileInstalled(t1,cid1,false) ; 22. OrionPoseReferenceTaken(t1,never,v0) ; 23. HandshakeStarted(orion,g1,orion,1) ; 24. HandshakeCompleted(orion,g1,1) ; 25. HandshakeReadByOrion(t1,h1,ri1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) ; 35. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) |
| REG-R4e-IDE-01-P09 | C-R2-1 : la seule lecture de la tentative suit l'événement (énoncé sans ordre vrai à tort) | IDE-01-P09 | vrai | faux | ∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s),pt,snap;att(s))@j ∧ readable(snap) ∧ ¬revoked(gfp,snap) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 5. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 6. TlsFingerprintResolved(s1,f1,p1) ; 7. ChannelAuthenticatedAtGateway(s1,f1,client) ; 8. ChallengeRequested(s1) ; 9. ChallengeIssued(g1,s1,c1,b1,p1) ; 10. ChallengeVerifiedByOrion(s1,c1,accepted) ; 11. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 12. RequestReceived(s1,t1;r1) ; 13. GatewayTrustStateRead(s1,pt_request,gq1) ; 14. ChallengeConsumed(s1,c1,t1) ; 15. RequestChecksPassed(s1,t1,ranks_1_12) ; 16. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 17. SlotReserved(p1,t1,0,1,none,ml_kem) ; 18. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 19. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 20. OrionInstallCallIssued(t1,cid1) ; 21. OrionProfileInstalled(t1,cid1,false) ; 22. OrionPoseReferenceTaken(t1,never,v0) ; 23. HandshakeStarted(orion,g1,orion,1) ; 24. HandshakeCompleted(orion,g1,1) ; 25. HandshakeReadByOrion(t1,h1,ri1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) ; 35. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) |
| REG-R4e-IDE-03-P10 | C-R2-1 : la seule lecture de la tentative suit l'événement (énoncé sans ordre vrai à tort) | IDE-03-P10 | vrai | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ∧ ¬(∃ dg,dsc,dx,dph,dd. SecretDisclosed(ca_pq,issuer,dg,dsc,dx,dph)@dd ∧ dd < i) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ leaf_authorised(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 5. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 6. TlsFingerprintResolved(s1,f1,p1) ; 7. ChannelAuthenticatedAtGateway(s1,f1,client) ; 8. ChallengeRequested(s1) ; 9. ChallengeIssued(g1,s1,c1,b1,p1) ; 10. ChallengeVerifiedByOrion(s1,c1,accepted) ; 11. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 12. RequestReceived(s1,t1;r1) ; 13. GatewayTrustStateRead(s1,pt_request,gq1) ; 14. ChallengeConsumed(s1,c1,t1) ; 15. RequestChecksPassed(s1,t1,ranks_1_12) ; 16. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 17. SlotReserved(p1,t1,0,1,none,ml_kem) ; 18. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 19. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 20. OrionInstallCallIssued(t1,cid1) ; 21. OrionProfileInstalled(t1,cid1,false) ; 22. OrionPoseReferenceTaken(t1,never,v0) ; 23. HandshakeStarted(orion,g1,orion,1) ; 24. HandshakeCompleted(orion,g1,1) ; 25. HandshakeReadByOrion(t1,h1,ri1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) ; 35. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) |
| REG-R4e-IDE-03-P12 | C-R2-1 : la seule lecture de la tentative suit l'événement (énoncé sans ordre vrai à tort) | IDE-03-P12 | vrai | faux | ∀ t,to,s0,c,g,resp,i,gfp,a,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ pair_authorised(snap,gfp,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 5. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 6. TlsFingerprintResolved(s1,f1,p1) ; 7. ChannelAuthenticatedAtGateway(s1,f1,client) ; 8. ChallengeRequested(s1) ; 9. ChallengeIssued(g1,s1,c1,b1,p1) ; 10. ChallengeVerifiedByOrion(s1,c1,accepted) ; 11. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 12. RequestReceived(s1,t1;r1) ; 13. GatewayTrustStateRead(s1,pt_request,gq1) ; 14. ChallengeConsumed(s1,c1,t1) ; 15. RequestChecksPassed(s1,t1,ranks_1_12) ; 16. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 17. SlotReserved(p1,t1,0,1,none,ml_kem) ; 18. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 19. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 20. OrionInstallCallIssued(t1,cid1) ; 21. OrionProfileInstalled(t1,cid1,false) ; 22. OrionPoseReferenceTaken(t1,never,v0) ; 23. HandshakeStarted(orion,g1,orion,1) ; 24. HandshakeCompleted(orion,g1,1) ; 25. HandshakeReadByOrion(t1,h1,ri1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) ; 35. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) |
| REG-R4e-IDE-03-P13 | C-R2-1 : la seule lecture de la tentative suit l'événement (énoncé sans ordre vrai à tort) | IDE-03-P13 | vrai | faux | ∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t;c0,tgt0,ts0,m,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ pq_target(snap,gfp,pqfp_of(tgt0)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 5. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 6. TlsFingerprintResolved(s1,f1,p1) ; 7. ChannelAuthenticatedAtGateway(s1,f1,client) ; 8. ChallengeRequested(s1) ; 9. ChallengeIssued(g1,s1,c1,b1,p1) ; 10. ChallengeVerifiedByOrion(s1,c1,accepted) ; 11. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 12. RequestReceived(s1,t1;r1) ; 13. GatewayTrustStateRead(s1,pt_request,gq1) ; 14. ChallengeConsumed(s1,c1,t1) ; 15. RequestChecksPassed(s1,t1,ranks_1_12) ; 16. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 17. SlotReserved(p1,t1,0,1,none,ml_kem) ; 18. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 19. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 20. OrionInstallCallIssued(t1,cid1) ; 21. OrionProfileInstalled(t1,cid1,false) ; 22. OrionPoseReferenceTaken(t1,never,v0) ; 23. HandshakeStarted(orion,g1,orion,1) ; 24. HandshakeCompleted(orion,g1,1) ; 25. HandshakeReadByOrion(t1,h1,ri1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) ; 35. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) |
| REG-R4e-IDE-03-P14 | C-R2-1 : la seule lecture de la tentative suit l'événement (énoncé sans ordre vrai à tort) | IDE-03-P14 | vrai | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ ¬leaf_retired(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 5. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 6. TlsFingerprintResolved(s1,f1,p1) ; 7. ChannelAuthenticatedAtGateway(s1,f1,client) ; 8. ChallengeRequested(s1) ; 9. ChallengeIssued(g1,s1,c1,b1,p1) ; 10. ChallengeVerifiedByOrion(s1,c1,accepted) ; 11. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 12. RequestReceived(s1,t1;r1) ; 13. GatewayTrustStateRead(s1,pt_request,gq1) ; 14. ChallengeConsumed(s1,c1,t1) ; 15. RequestChecksPassed(s1,t1,ranks_1_12) ; 16. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 17. SlotReserved(p1,t1,0,1,none,ml_kem) ; 18. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 19. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 20. OrionInstallCallIssued(t1,cid1) ; 21. OrionProfileInstalled(t1,cid1,false) ; 22. OrionPoseReferenceTaken(t1,never,v0) ; 23. HandshakeStarted(orion,g1,orion,1) ; 24. HandshakeCompleted(orion,g1,1) ; 25. HandshakeReadByOrion(t1,h1,ri1) ; 26. OrionHandshakeProofEvaluated(t1,accepted) ; 27. ConfirmationSent(t1,c1) ; 28. ConfirmationReceived(s1,t1) ; 29. ConfirmationAccepted(p1,t1,c1,1) ; 30. GatewayTrustStateRead(s1,pt_commit,gk1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) ; 35. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) |
| REG-R4-reuse | C-R2-1 : identifiant de tentative réemployé par une nouvelle séquence, état de la première gardé ; l'ancien texte est l'énoncé de IDE-03-P14, vrai à tort sur cette trace, le nouveau est IDE-03-P16 | IDE-03-P16 | vrai | faux | ∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ has_trust_state(prof(s0)) ⇒ ∃ j,pt,snap. OrionTrustStateRead(prof(s0),pt,snap;att(s0))@j ∧ j < i ∧ ¬leaf_retired(snap,gleaf(resp)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_a1;a1) ; 5. NegotiationAttemptFailed(pr1,1,transport,unchanged) ; 6. OrionNegotiationEnded(pr1,failed,1) ; 7. OrionNegotiationStarted(pr1,connect,1;a1) ; 8. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 9. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 10. TlsFingerprintResolved(s1,f1,p1) ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) ; 12. ChallengeRequested(s1) ; 13. ChallengeIssued(g1,s1,c1,b1,p1) ; 14. ChallengeVerifiedByOrion(s1,c1,accepted) ; 15. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 16. RequestReceived(s1,t1;r1) ; 17. GatewayTrustStateRead(s1,pt_request,gq1) ; 18. ChallengeConsumed(s1,c1,t1) ; 19. RequestChecksPassed(s1,t1,ranks_1_12) ; 20. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 21. SlotReserved(p1,t1,0,1,none,ml_kem) ; 22. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 23. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 24. OrionInstallCallIssued(t1,cid1) ; 25. OrionProfileInstalled(t1,cid1,false) ; 26. OrionPoseReferenceTaken(t1,never,v0) ; 27. HandshakeStarted(orion,g1,orion,1) ; 28. HandshakeCompleted(orion,g1,1) ; 29. HandshakeReadByOrion(t1,h1,ri1) ; 30. OrionHandshakeProofEvaluated(t1,accepted) ; 31. ConfirmationSent(t1,c1) ; 32. ConfirmationReceived(s1,t1) ; 33. ConfirmationAccepted(p1,t1,c1,1) ; 34. GatewayTrustStateRead(s1,pt_commit,gk1) ; 35. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 36. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 37. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 38. OrionDeclaredUp(t1) |
| REG-R3-reload-faithful | I-R2-1 | IDE-02-P06 | vrai | vrai | ∀ r,pa,i,s1,pt1,sn1,a,s2,pt2,sn2,b. NetworkConfigReloadFailed(r,pa)@i ∧ GatewayTrustStateRead(s1,pt1,sn1)@a ∧ GatewayTrustStateRead(s2,pt2,sn2)@b ∧ a < i ∧ i < b ∧ ¬(∃ x1,x2,x3,x4,x5,x6,x7,mm. PeerAdmitted(x1,x2,x3,x4,x5,x6,x7)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. NetworkConfigReloaded(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationCommitted(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationAdmissionActivated(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. TrustGenerationRetired(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. SlotRevoked(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,mm. ProcessStarted(x1,x2)@mm ∧ a < mm ∧ mm < b) ⇒ ¬(∃ w,f. admits_tls(sn1,w,f) ∧ ¬admits_tls(sn2,w,f)) ∧ ¬(∃ w,f. admits_tls(sn2,w,f) ∧ ¬admits_tls(sn1,w,f)) ∧ ¬(∃ v,q. admits_pq(sn1,v,q) ∧ ¬admits_pq(sn2,v,q)) ∧ ¬(∃ v,q. admits_pq(sn2,v,q) ∧ ¬admits_pq(sn1,v,q)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 4. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 5. GatewayTrustStateRead(s1,pt_conn,re1) ; 6. NetworkConfigReloadFailed(rr1,pa1) ; 7. GatewayTrustStateRead(s2,pt_conn,rf1) |
| REG-R3-reload-silent | I-R2-1, I-R3-1 : seul le rechargement agit (H-RELOAD-SER tient), application partielle | IDE-02-P06 | faux | faux | ∀ r,pa,i,s1,pt1,sn1,a,s2,pt2,sn2,b. NetworkConfigReloadFailed(r,pa)@i ∧ GatewayTrustStateRead(s1,pt1,sn1)@a ∧ GatewayTrustStateRead(s2,pt2,sn2)@b ∧ a < i ∧ i < b ∧ ¬(∃ x1,x2,x3,x4,x5,x6,x7,mm. PeerAdmitted(x1,x2,x3,x4,x5,x6,x7)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. NetworkConfigReloaded(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationCommitted(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationAdmissionActivated(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. TrustGenerationRetired(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. SlotRevoked(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,mm. ProcessStarted(x1,x2)@mm ∧ a < mm ∧ mm < b) ⇒ ¬(∃ w,f. admits_tls(sn1,w,f) ∧ ¬admits_tls(sn2,w,f)) ∧ ¬(∃ w,f. admits_tls(sn2,w,f) ∧ ¬admits_tls(sn1,w,f)) ∧ ¬(∃ v,q. admits_pq(sn1,v,q) ∧ ¬admits_pq(sn2,v,q)) ∧ ¬(∃ v,q. admits_pq(sn2,v,q) ∧ ¬admits_pq(sn1,v,q)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 4. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 5. GatewayTrustStateRead(s1,pt_conn,re1) ; 6. NetworkConfigReloadFailed(rr1,pa1) ; 7. GatewayTrustStateRead(s2,pt_conn,rf1) |
| REG-R3-reload-admitted-before | I-R2-1, I-R3-1 : seul le rechargement agit (H-RELOAD-SER tient), application partielle | IDE-02-P06 | vrai | faux | ∀ r,pa,i,s1,pt1,sn1,a,s2,pt2,sn2,b. NetworkConfigReloadFailed(r,pa)@i ∧ GatewayTrustStateRead(s1,pt1,sn1)@a ∧ GatewayTrustStateRead(s2,pt2,sn2)@b ∧ a < i ∧ i < b ∧ ¬(∃ x1,x2,x3,x4,x5,x6,x7,mm. PeerAdmitted(x1,x2,x3,x4,x5,x6,x7)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. NetworkConfigReloaded(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationCommitted(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationAdmissionActivated(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. TrustGenerationRetired(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. SlotRevoked(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,mm. ProcessStarted(x1,x2)@mm ∧ a < mm ∧ mm < b) ⇒ ¬(∃ w,f. admits_tls(sn1,w,f) ∧ ¬admits_tls(sn2,w,f)) ∧ ¬(∃ w,f. admits_tls(sn2,w,f) ∧ ¬admits_tls(sn1,w,f)) ∧ ¬(∃ v,q. admits_pq(sn1,v,q) ∧ ¬admits_pq(sn2,v,q)) ∧ ¬(∃ v,q. admits_pq(sn2,v,q) ∧ ¬admits_pq(sn1,v,q)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 4. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 5. GatewayTrustStateRead(s1,pt_conn,re1) ; 6. PeerAdmitted(p2,f5,pf5,1,hybrid,25,false) ; 7. NetworkConfigReloadFailed(rr1,pa1) ; 8. GatewayTrustStateRead(s2,pt_conn,rf1) |
| REG-R3-reload-admitted-after | I-R2-1 | IDE-02-P06 | vrai | faux | ∀ r,pa,i,s1,pt1,sn1,a,s2,pt2,sn2,b. NetworkConfigReloadFailed(r,pa)@i ∧ GatewayTrustStateRead(s1,pt1,sn1)@a ∧ GatewayTrustStateRead(s2,pt2,sn2)@b ∧ a < i ∧ i < b ∧ ¬(∃ x1,x2,x3,x4,x5,x6,x7,mm. PeerAdmitted(x1,x2,x3,x4,x5,x6,x7)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. NetworkConfigReloaded(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationCommitted(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationAdmissionActivated(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. TrustGenerationRetired(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. SlotRevoked(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,mm. ProcessStarted(x1,x2)@mm ∧ a < mm ∧ mm < b) ⇒ ¬(∃ w,f. admits_tls(sn1,w,f) ∧ ¬admits_tls(sn2,w,f)) ∧ ¬(∃ w,f. admits_tls(sn2,w,f) ∧ ¬admits_tls(sn1,w,f)) ∧ ¬(∃ v,q. admits_pq(sn1,v,q) ∧ ¬admits_pq(sn2,v,q)) ∧ ¬(∃ v,q. admits_pq(sn2,v,q) ∧ ¬admits_pq(sn1,v,q)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 4. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 5. GatewayTrustStateRead(s1,pt_conn,re1) ; 6. NetworkConfigReloadFailed(rr1,pa1) ; 7. PeerAdmitted(p2,f5,pf5,1,hybrid,25,false) ; 8. GatewayTrustStateRead(s2,pt_conn,rf1) |
| REG-R3-commit-snapshot | m-R2-1 | IDE-04-P10 | vrai | faux | ∀ p,t,c,gen,m,g,s,tgt,ts,req,i,k. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@k ⇒ ∃ w,l. ClockRead(gateway,wall,w,commit_validity(s))@l ∧ k < l ∧ l < i ∧ cert_checks_ok(cert_of(req),w) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g1,orion,1) ; 25. HandshakeCompleted(orion,g1,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 32. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 33. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 34. OrionDeclaredUp(t1) |
| REG-R3-other-peer | m-R2-2 | AUT-03-P10 | vrai | faux | ∀ t,cid,i,b. OrionHandshakeProofEvaluated(t,accepted)@i ∧ OrionProfileInstalled(t,cid,false)@b ⇒ ∃ hv,ri,h,w,ini,x0,ss,x,cc. HandshakeReadByOrion(t,hv,ri)@h ∧ HandshakeStarted(orion,w,ini,x0)@ss ∧ HandshakeCompleted(orion,w,x)@cc ∧ b < ss ∧ ss < cc ∧ cc < h ∧ h < i ∧ at(hv) = x | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. OrionNegotiationStarted(pr1,connect,1;a_s1) ; 4. OrionTrustStateRead(pr1,pt_conn,on_s1;a_s1) ; 5. ChannelAuthenticatedAtOrion(s1,gl1,pin) ; 6. GatewayTrustStateRead(s1,pt_conn,gc_s1) ; 7. TlsFingerprintResolved(s1,f1,p1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. ChallengeRequested(s1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. ChallengeVerifiedByOrion(s1,c1,accepted) ; 12. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 13. RequestReceived(s1,t1;r1) ; 14. GatewayTrustStateRead(s1,pt_request,gq1) ; 15. ChallengeConsumed(s1,c1,t1) ; 16. RequestChecksPassed(s1,t1,ranks_1_12) ; 17. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 18. SlotReserved(p1,t1,0,1,none,ml_kem) ; 19. ResponseSigned(t1,ml_kem,30,86400;g1,c1,x1) ; 20. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1,x1) ; 21. OrionInstallCallIssued(t1,cid1) ; 22. OrionProfileInstalled(t1,cid1,false) ; 23. OrionPoseReferenceTaken(t1,never,v0) ; 24. HandshakeStarted(orion,g2,orion,1) ; 25. HandshakeCompleted(orion,g2,1) ; 26. HandshakeReadByOrion(t1,h1,ri1) ; 27. OrionHandshakeProofEvaluated(t1,accepted) ; 28. ConfirmationSent(t1,c1) ; 29. ConfirmationReceived(s1,t1) ; 30. ConfirmationAccepted(p1,t1,c1,1) ; 31. GatewayTrustStateRead(s1,pt_commit,gk1) ; 32. ClockRead(gateway,wall,w1000,commit_validity(s1)) ; 33. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 34. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 35. OrionDeclaredUp(t1) |
| REG-R4-reload-other-peer | I-R3-1 : gateway fidèle, H-RELOAD-SER violée (la génération d'un autre pair est validée pendant le rechargement) ; sans l'hypothèse l'énoncé est faux | IDE-02-P06 | vrai | faux | ∀ r,pa,i,s1,pt1,sn1,a,s2,pt2,sn2,b. NetworkConfigReloadFailed(r,pa)@i ∧ GatewayTrustStateRead(s1,pt1,sn1)@a ∧ GatewayTrustStateRead(s2,pt2,sn2)@b ∧ a < i ∧ i < b ∧ ¬(∃ x1,x2,x3,x4,x5,x6,x7,mm. PeerAdmitted(x1,x2,x3,x4,x5,x6,x7)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. NetworkConfigReloaded(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationCommitted(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. ClientGenerationAdmissionActivated(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,mm. TrustGenerationRetired(x1,x2,x3)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,x3,x4,mm. SlotRevoked(x1,x2,x3,x4)@mm ∧ a < mm ∧ mm < b) ∧ ¬(∃ x1,x2,mm. ProcessStarted(x1,x2)@mm ∧ a < mm ∧ mm < b) ⇒ ¬(∃ w,f. admits_tls(sn1,w,f) ∧ ¬admits_tls(sn2,w,f)) ∧ ¬(∃ w,f. admits_tls(sn2,w,f) ∧ ¬admits_tls(sn1,w,f)) ∧ ¬(∃ v,q. admits_pq(sn1,v,q) ∧ ¬admits_pq(sn2,v,q)) ∧ ¬(∃ v,q. admits_pq(sn2,v,q) ∧ ¬admits_pq(sn1,v,q)) | 1. ProcessStarted(gateway_proc,b1) ; 2. PeerAdmitted(p1,f1,pf1,1,hybrid,25,false) ; 3. PeerAdmitted(p2,f5,pf5,1,hybrid,25,false) ; 4. GatewayTrustStateRead(none,pt_reload_entry,re1) ; 5. GatewayTrustStateRead(s1,pt_conn,re1) ; 6. ClientGenerationCommitted(p2,2,900) ; 7. GatewayTrustStateRead(none,pt_reload_failed,rf1) ; 8. NetworkConfigReloadFailed(rr1,pa1) ; 9. GatewayTrustStateRead(s2,pt_conn,rf1) |
| REG-R5a-AUT-03-P08 | réserve 6 de la ronde 4 : une reconnexion (autre boucle, raison connect) commence entre l'expiration et l'enregistrement de l'échec ; l'ancien énoncé était faux à tort | AUT-03-P08 | faux | vrai | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. OrionNegotiationStarted(pr1,connect,1;b1) ; 5. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) |
| REG-R5b-AUT-03-P08 | réserve 6 de la ronde 4 : la boucle lance la tentative suivante sans échec enregistré ; l'énoncé restreint le refuse toujours | AUT-03-P08 | faux | faux | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. OrionNegotiationStarted(pr1,retry,2;a2) |
| REG-R5c-AUT-03-P08 | réserve 6 de la ronde 4 : après la reconnexion, la nouvelle boucle échoue puis réessaie ; l'ancien énoncé était faux à tort | AUT-03-P08 | faux | vrai | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. OrionNegotiationStarted(pr1,connect,1;b1) ; 5. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 6. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 7. OrionNegotiationStarted(pr1,retry,2;b2) |
| REG-R5d-AUT-03-P08 | réserve 6 de la ronde 4 : l'échec n'est enregistré qu'après le début de la tentative suivante ; l'énoncé restreint le refuse toujours | AUT-03-P08 | faux | faux | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. OrionNegotiationStarted(pr1,retry,2;a2) ; 5. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) |
| REG-R5e-AUT-03-P08 | I-1 de la revue d'ensemble : commit de la troisième tentative perdu, puis renouvellement sans échec enregistré ; l'énoncé de la vague finale (raison retry, numéro suivant) était vrai à tort | AUT-03-P08 | vrai | faux | ∀ t,i,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),retry,n2;na)@k ∧ i < k ∧ n2 = attempt_of(t) + 1 ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,retry,3;a3) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. OrionNegotiationStarted(pr1,renewal,1;a4) |
| REG-R5f-AUT-03-P08 | m-2 de la revue d'ensemble : l'échec n'est enregistré qu'avant l'expiration ; protège i < f | AUT-03-P08 | faux | faux | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) ; 4. TimerExpired(commit_wait,orion,t1) ; 5. OrionNegotiationStarted(pr1,retry,2;a2) |
| REG-R5g-AUT-03-P08 | m-2 de la revue d'ensemble : seul l'échec d'un autre numéro est enregistré ; protège attempt_of(t) | AUT-03-P08 | faux | faux | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. NegotiationAttemptFailed(pr1,2,commit_timeout,unchanged) ; 5. OrionNegotiationStarted(pr1,retry,2;a2) |
| REG-R5h-AUT-03-P08 | I-1 de la revue d'ensemble : une réparation par handshake vieilli (VpnController::connect, raison repair) commence entre l'expiration et l'enregistrement de l'échec ; l'ancien énoncé était faux à tort | AUT-03-P08 | faux | vrai | ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k | 1. OrionNegotiationStarted(pr1,connect,1;a1) ; 2. ConfirmationSent(t1,c1) ; 3. TimerExpired(commit_wait,orion,t1) ; 4. OrionNegotiationStarted(pr1,repair,1;b1) ; 5. NegotiationAttemptFailed(pr1,1,commit_timeout,unchanged) |
<!-- END:regressions -->

## Frontières et transmissions

<!-- BEGIN:frontieres -->
| Identifiant | Reçu de PROP-FRA | Réponse | Propriétés |
| --- | --- | --- | --- |
| H-01 | AUT-01 : la gateway désignée (tgt) par la requête acceptée est celle qu'Orion a choisie ; FRA-02-P04 ne porte que la comparaison locale. | AUT-01-P05 (tgt de la requête acceptée égal à la cible d'Orion) et AUT-01-P09 (la gateway qui accepte est celle qu'Orion a visée) ; côté Orion AUT-01-P17. Direction : la gateway conclut sur Orion honnête ; Orion conclut sur la gateway signataire. MUT-02 contredit AUT-01-P09 et FRA-02-P04. | AUT-01-P05, AUT-01-P09, AUT-01-P17 |
| H-02 | AUT-01, AUT-02 : liaison au canal ou relais en temps réel (RPL-09). | Le contrat ne lie pas la requête au canal TLS d'Orion ; il revendique l'accord complet sur chaque champ signé et la gateway nommée, y compris sous le cumul ADV-C-TLS plus ADV-G-TLS (profil composé manquant au noyau). AUT-01-P19 énonce que la requête acceptée sur une autre connexion est exactement celle d'Orion pour la gateway visée ; AUT-01-E02 montre le relais ; l'absence de liaison de canal est une limite explicite. Pour AUT-02 : la confirmation et le commit sont liés aux messages précédents (AUT-02-P05) ; la liaison de canal n'est pas revendiquée. | AUT-01-P19, AUT-01-P05, AUT-01-P09, AUT-02-P05 |
| H-03 | FIL-02 : séparation des domaines entre confirmation et commit (RPL-18). | FIL-02-P02 (octets signés de la confirmation et du commit distincts pour un même couple), FIL-02-P01 (contexte et préfixe par type), FIL-02-P07 (domaines sans préfixe commun) ; AUT-02-P04 et P11 (domaine attendu à l'acceptation). | FIL-02-P02, FIL-02-P01, FIL-02-P07, AUT-02-P04, AUT-02-P11 |
| H-04 | AUT-02 : un commit signé implique une confirmation acceptée de la même transaction. | AUT-02-P07 (un commit signé implique une confirmation acceptée de même transaction, challenge, génération et pair), AUT-02-P12 (génération courante du slot). | AUT-02-P07, AUT-02-P12 |
| H-05 | RPL-00 | Liaison à la gateway : MUT-02 retire la comparaison ; l'attendu corrigé est dans R-07. | AUT-01-P09 |

- Frontière AUT-03 / ETAT-03 : AUT-03 porte le côté Orion entier : ordre local, lecture strictement plus récente que la référence prise à la pose, et handshake fait avec le candidat (P04, P10). ETAT-03 porte le côté gateway : le handshake du candidat observé avant le commit signé.
- Importé : HYP-18 (lectures du backend) et HYP-09 (un handshake réussi utilise les clés et le PSK sélectionnés) pour AUT-03-P10 ; HYP-07 pour l'ordre. Aucune hypothèse H-ETAT03-*.
- Non importé : Le contenu candidat de B09 pour H-ETAT03-* (IMP-01 plus IMP-02 plus HYP-09) n'est utilisé par aucun énoncé.
- Contenu candidat de B09 (H-ETAT03) : Non équivalent à ETAT-03 : AUT-03-P10 ne parle que de l'observation d'Orion ; elle reste compatible avec un commit signé sans handshake côté gateway, qu'ETAT-03 interdit.
- Cible : AUT-03-P09 est la fiche Cible : lecture monotone du backend Linux et Windows (EXP-01, EXP-02) ; composant ouvert faute de mesure, verdict ouverte.
- Réserve N-3 de B12 : Le noyau de 19 profils ne porte pas IDE-04 sous compromission de la CA-PQ ou de l'émetteur délégué ; IDE-04-P11 et IDE-03-P10 (garde datée sur SecretDisclosed(ca_pq,issuer)) portent la revendication sous les profils hors noyau, IDE-04-E03 montre la trace avec un certificat forgé par la clé divulguée ; aucun profil n'est ajouté au noyau (R-05).
<!-- END:frontieres -->

## Hypothèses proposées

Hypothèses que `hypotheses.yaml` ne contient pas et dont une fiche dépend. Elles sont proposées, non admises : le lot destinataire les inscrit
ou les refuse. Une fiche ne peut citer une hypothèse inconnue que si elle figure ici (règle X-27).

<!-- BEGIN:hypotheses -->
| Hypothèse | État | Destinataire | Énoncé | Garanti par le contrat | Non garanti | Distincte de | Non-circularité | Sans elle | Fiches |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| H-RELOAD-SER | proposée | SPEC-HYPOTHESES | Entre l'instantané d'entrée (pt_reload_entry) et l'instantané d'échec (pt_reload_failed) d'un rechargement refusé, aucune opération autre que ce rechargement ne modifie les attributions d'empreintes TLS et PQ aux pairs. | Le contrat donne un sérialiseur par pair : il « couvre au moins la clé WireGuard du pair », hot-reload et révocation compris (§11.1). Deux opérations sur un même pair ne se chevauchent donc pas. | L'exclusion entre le rechargement entier et une opération sur un autre pair (commit d'une génération cliente, retrait, révocation, admission, second rechargement) : un verrou commun à tous les pairs est permis (§11.1), non exigé. | HC-09 (une seule instance, pas d'écrivain externe du plan de données, proposée) : elle porte sur les autres processus, non sur les opérations internes de heliosd ; elle ne s'applique pas ici et n'est pas citée par la fiche. | Non circulaire : les effets du rechargement lui-même, application partielle comprise, restent dans le modèle, et c'est leur absence que la fiche conclut. Cas REG-R3-reload-silent et REG-R3-reload-admitted-before : seul le rechargement agit, l'hypothèse tient, IDE-02-P06 est fausse. | IDE-02-P06 est fausse sur une gateway fidèle au contrat : le commit de la génération d'un autre pair entre les deux instantanés les fait différer (cas REG-R4-reload-other-peer). | IDE-02-P06 |
<!-- END:hypotheses -->

## Révisions

<!-- BEGIN:revisions -->
| Révision | Changement | Motif |
| --- | --- | --- |
| R-01 | Arguments ajoutés ou retirés aux événements (event_additions, contrôlés par X-17 et X-23). Formes reprises de PROP-FRA sans écart : ChallengeIssued, RequestSent(s0,t;c,tgt,ts,m,req), RequestReceived(s,t;req), RequestAccepted, ResponseSigned (g,c), ResponseVerifiedByOrion (s0,c,g), CommitSigned, CommitVerifiedByOrion. Extension propre à PROP-IDE : le terme signé resp, ajouté en dernier à ResponseSigned et à ResponseVerifiedByOrion. | Conventions communes de B15 ; l'accord d'AUT-01 sur les champs de la réponse demande le terme resp (proposition SG-3). |
| R-02 | Le troisième argument d'AdversaryMessageInjected est l'origine (AUT-01-E02 : origine s0). RequestChecksPassed n'est employé que dans le sens des rangs 1 à 11 réussis (littéral ranks_1_11, FIL-01-P09). Le deuxième argument de RequestRejected est un rang de la liste fermée stages (liste fermée conventions.stages de PROP-FRA : challenge, forms, freshness, target, wireguard_key, floor, certificate, fingerprint, signature, cache, concurrency, reservation, protocol, peer, confirmation, internal) : noms alignés sur les rangs du §13 étape 4 ;. RequestRejected ferme la connexion et détruit le challenge : aucune atteignabilité ne continue sur la connexion refusée. | Définitions d'events.yaml et conventions communes de B15 (revue de PROP-FRA). |
| R-03 | honnete(p) a la seule définition de PROP-FRA (conventions.honnete, recopiée et comparée par Y-05) : ni l'hôte ni la clé ML-DSA du pair ne sont à l'adversaire. Les autres compromissions sont datées dans la formule : absence, avant l'instant, de SecretDisclosed(kind,détenteur,…) pour tls_key, mldsa_key ou ca_pq. Les règles X-19 à X-25 de PROP-FRA s'appliquent à toute propriété sur des événements ; les propriétés de fonction sont exemptées par conventions.exempt, avec la raison. | Une garde en prose n'est pas modélisable ; une seule définition pour les deux lots ; un secret est daté. |
| R-04 | Les profils de adversary.profiles sont ceux du noyau de 19 profils (X-18), alternatifs sauf « cumulé ». Les profils du registre (ADV-C-TLS-WG, ADV-C-MLDSA-WG, ADV-C-GEN-MIX, ADV-G-TLS-MLDSA, ADV-CA-PQ, ADV-ISSUER-PQ) ne sont cités que dans la table compromise de chaque fiche, qui dit sous quelles divulgations l'énoncé reste revendiqué. Le cumul ADV-C-TLS plus ADV-G-TLS (relais, AUT-01-P19, AUT-01-E02) n'existe pas dans adversary.yaml : profil composé manquant, déclaré, non ajouté au noyau (règle de sortie de adversary.yaml). | Le noyau n'est pas modifié ; la revendication de chaque énoncé sous chaque divulgation du catalogue (l. 88-103) doit pourtant être dite. |
| R-05 | Catalogue l. 101 (chaque autorité séparément) : IDE-01 à IDE-04 nomment ADV-CA-TLS, ADV-OOB, ADV-CA-PQ et ADV-ISSUER-PQ dans la table des compromissions. Ces quatre profils sont hors du noyau de 19 ; ils y entrent par la règle de sortie (exit_rule de adversary.yaml, SR-02) sans ajout au noyau. CA-PQ et émetteur : IDE-04-P11 et IDE-03-P10 portent la revendication et IDE-04-E03 la montre avec un certificat forgé par la clé divulguée. CA TLS et confirmation hors bande : aucune affirmation fondée sur l'ancre compromise n'est revendiquée. | Réserve N-3 de B12 et ligne 101 du catalogue. |
| R-06 | Les énoncés de FIL-02, AUT-01-P20 et AUT-01-P21 sont alignés sur le §8 corrigé par D-60 (commits 1c2d9f09 et 71548d0d, absents de la branche de ce lot, lus par git show) : dans le certificat PQ, la requête et la réponse, une clé WireGuard est signée sous text_key (44:u32 \|\| base64) et une empreinte sous text_hash (64:u32 \|\| hex), l'engagement HMAC sous son texte hexadécimal ; la libération dans le tunnel, l'invitation et la demande d'enrôlement gardent 32 octets décodés, sans longueur. Aucun énoncé ne change : ils portent sur l'injectivité des octets signés et sur leur dépendance à chaque champ, non sur leur forme. Les paraphrases du contrat (FIL-02-P04, P05, P06, P10, P11, AUT-01-P20, P21) et les rubriques Rust (FIL-02-P03 à P06, AUT-01-P20, P21) sont réécrites ; l'écart (a) est clos. | D-60 a corrigé le contrat, qui prime (DEC-16) : les 32 octets décodés ne sont plus normatifs pour le certificat, la requête et la réponse (constat m-R4-2). Le contrat de cette branche est antérieur à la correction : les citations sont des paraphrases qui nomment le commit. |
| R-07 | MUT-02 (retrait de la comparaison de la cible) contredit AUT-01-P09, FRA-02-P04 et aussi AUT-01-P19 dès que deux gateways sont dans la portée (un relais vers g2 fait accepter sur s ≠ s0 une requête visant g1). FRA-02-P03 reste établie. | P19 conclut tgt0 = ident(g) : l'ancien attendu (P19 établie) était faux. |
| R-08 | FIL-01-P09 est retirée : « rejeté avant mutation du slot » reste sans porteur dans ce lot (clause C05 de FIL-01), transmise à PROP-ETAT (B16) pour être énoncée sous ETAT-01 et portée par TLA-01. | Ni RUST-01 ni RUST-05 ne vérifient un ordre d'événements, et aucun TLA ne liste FIL-01. |
| R-09 | Retrait, révocation et validité sont énoncés sur l'instantané et l'horloge LUS au point de contrôle (GatewayTrustStateRead, OrionTrustStateRead, ClockRead), non à l'instant de l'événement. La forme forte (« aucun événement après la décision ou après not_after ») n'est pas revendiquée. | Le contrat juge à la lecture (§11.2 étape 4) ; la forme forte est fausse dans un modèle fidèle (constat C-2). |
| R-10 | Le handshake accepté par Orion (strictement plus récent que la référence et fait avec le candidat) appartient à AUT-03 (P04, P10), sous HYP-09 et HYP-18 ; ETAT-03 reste le côté gateway. | ETAT-03 porte sur le commit signé, donc sur l'observation de la gateway (constat I-5). |
| R-11 | Unicité des empreintes énoncée aussi sur l'instantané lu (IDE-02-P10, P11 : générations active, suivante, en attente) ; l'admission exigée par IDE-03-P01 et IDE-04-P11 admet la génération N+1 (ClientGenerationCommitted). | ClientGenerationCommitted ne porte aucune empreinte (constat I-6). |
| R-12 | Les lectures d'état d'Orion exigées avant une authentification, une requête ou une réponse sont celles de la tentative qui a ouvert la connexion : OrionTrustStateRead porte un identifiant de tentative (argument attempt, à la place de connection) et la connexion s y est reliée par att(s). Fiches IDE-01-P08, P09, IDE-03-P10, P12, P13, P14. Aucune relecture n'est imposée ; une lecture sert toutes les connexions de la tentative. | Orion lit une fois par tentative, avant toute connexion, et la seconde cible du §13 étape 7 part sur une nouvelle connexion avec le même instantané ; une lecture d'une tentative précédente ne suffit pas, celle d'une autre tentative n'invalide rien (constats N-1, H-2, C-R2-1 ; la forme de la ronde 3, par connexion, a été refusée). |
| R-13 | Changements d'observable et de condition, à approuver (SG-7) : identifiant de tentative sur OrionTrustStateRead (détail en R-14) ; points pt_reload_entry et pt_reload_failed de GatewayTrustStateRead (connexion none) ; IDE-02-P06 compare les deux instantanés du rechargement, sans liste d'exclusions, sous H-RELOAD-SER (hypothèse proposée), et IDE-02-E02 suit ; IDE-04-P10 lit l'instantané du commit et cert_checks_ok reçoit instantané, clé attendue et empreinte ; AUT-03-P10 lie le pair du handshake à la gateway du profil. | Constats C-R2-1, I-R2-1, I-R3-1, m-R2-1, m-R2-2. |
| R-14 | Ronde 4, à approuver (SG-7). Observables : argument attempt ajouté à OrionNegotiationStarted, qui porte l'identifiant de la tentative qu'il ouvre, et à OrionTrustStateRead ; fonction att(s). Fiche nouvelle IDE-03-P16 : deux débuts de tentative ne portent jamais le même identifiant. Changements de forme imposés par l'arité, sans changement de sens : IDE-01-P13 et AUT-03-P08 quantifient l'identifiant sans le contraindre, AUT-03-E02 de même ; IDE-01-E01 lie sa lecture et son début à att(s). IDE-03-E04 : deux connexions d'une même tentative sur un seul instantané, sans mise à jour avant la réponse. Définition de pq_target : « une feuille appariée » et non « la seule ». IDE-02-P06 : l'hypothèse proposée H-RELOAD-SER est inscrite (proposed_hypotheses) et citée dans le champ hypotheses de la fiche ; l'énoncé ne change pas. | Constats C-R2-1, I-R3-1, m-R3-1. L'unicité ne peut s'énoncer que sur l'événement qui ouvre la tentative : attempt_no recommence à chaque séquence. |
| R-15 | Vague finale de B15, à approuver (SG-7). AUT-03-P08 est affaiblie : elle n'exige plus l'échec enregistré avant une tentative de raison connect ou repair. Ancien énoncé : « ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k ». Nouvel énoncé : « ∀ t,i,r,n2,na,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ∧ OrionNegotiationStarted(profile_of(t),r,n2;na)@k ∧ i < k ∧ r ≠ connect ∧ r ≠ repair ⇒ ∃ cause,psk,f. NegotiationAttemptFailed(profile_of(t),attempt_of(t),cause,psk)@f ∧ i < f ∧ f < k ». Un état intermédiaire de la vague (raison retry et numéro attempt_of(t) + 1 seulement) est écarté : il laissait passer un renouvellement après la perte du commit de la dernière tentative (cas REG-R5e). IDE-03-E02 est renforcée : elle exige deux débuts de tentative du profil, de même raison et de même numéro, aux identifiants distincts, et IDE-03-P16 la cite (m-R4-1). Sans changement d'énoncé : une seule lecture de l'état d'Orion par tentative dans toutes les traces (réserve 3) ; cas REG-R4e (lecture après l'événement) et REG-R5a à REG-R5h ; AUT-03-P05 déclarée dans conventions.never_reached (X-25). | Réserve 6 de la ronde 4 et constat I-1 de la revue d'ensemble : sous deux boucles concurrentes du même profil, l'ancien AUT-03-P08 était faux sur une trace fidèle. VpnController::connect interrompt la tâche en cours sans attendre sa fin (controller.rs, abort_task) et lance une nouvelle boucle, dont le début peut précéder l'enregistrement de l'échec de la tentative interrompue ; la réparation par handshake vieilli passe par le même appel (renegotiate_on_stale_handshake), d'où l'exclusion de repair avec connect. m-R4-1 : IDE-03-E04 n'a qu'une tentative et ne pouvait pas atteindre l'antécédent de IDE-03-P16 avec deux instants distincts. |
| R-16 | Réalignement sur le §13 étape 4 récrit par D-86 : conventions.stages recopiées de PROP-FRA (citations, rangs, ordre), rang cité et écart d'ordre d'IDE-02-P08. | Correction de contrat D-86 ; aucun énoncé formel n'est modifié. |
| R-17 | 2026-12-24 : FIL-01-P05 limitée aux longueurs et formes du décodage (prédicat crypto_shape_ok à la place de crypto_inputs_ok) ; FIL-01-P10 (FIPS 204) et P11 (FIPS 203) ajoutées ; étages recopiés de PROP-FRA ; littéral ranks_1_11 remplacé par ranks_1_12. | Arbitrage de Fable après D-86. |
| R-18 | 2026-12-24, relecture : FIL-01-P12 ajoutée (FIPS 203 avant décapsulation) ; portée de FIL-01-P11 limitée à l'encapsulation par la gateway ; malformed cite le seul rang 2. | La limitation de FIL-01-P05 avait perdu la décapsulation ; malformed ne désigne que les formes. |
| R-19 | 2026-12-24, relecture : adversaire de FIL-01-P12 corrigé (ADV-NET et ADV-GW-ALT au lieu de ADV-PEER), profil ADV-GW-ALT ajouté à l'atteignabilité FIL-01-E01. | Profil recopié à tort de FIL-01-P11. |

| Événement | Arguments ajoutés | Arguments retirés |
| --- | --- | --- |
| ChallengeIssued | gateway | expires_in_secs |
| RequestSent | challenge, target, timestamp, req | client_nonce, candidate_id_model |
| RequestAccepted | target, timestamp, req |  |
| ResponseSigned | gateway, challenge, resp |  |
| ResponseVerifiedByOrion | connection, challenge, gateway, resp |  |
| CommitSigned | gateway |  |
| CommitVerifiedByOrion | connection, challenge, gateway |  |
| RequestReceived | req |  |
| OrionTrustStateRead | attempt |  |
| OrionNegotiationStarted | attempt |  |
<!-- END:revisions -->

## Ambiguïtés

<!-- BEGIN:ambiguites -->
| Ambiguïté | Lecture retenue |
| --- | --- |
| AMB-22 | Instant de la fenêtre de validité d'un certificat PQ : l'horloge murale du vérificateur à l'instant de la vérification (IDE-04-P07) puis au commit (IDE-04-P10). |
| AMB-96 | Bornes de la fenêtre incluses des deux côtés (not_before ≤ now ≤ not_after), comme le code ; la lecture exclusive en fin de fenêtre refuserait plus tôt et n'est pas la plus défavorable à la sécurité. |
| AMB-67 | « Génération » : une admission (empreinte TLS, empreinte PQ) d'un pair, numérotée par cert_generation (IDE-03-P01) ; la génération du slot (AUT-02-P06) est le compteur de ETAT-01, distinct. |
| AMB-68 | « Activation » : activation_at de la rotation ; avant elle seule la génération active est admise, de activation_at à not_after les deux (IDE-03-P04). |
| AMB-70 | Feuilles actives et suivantes d'Orion : une paire (TLS, PQ) autorisée ; la feuille PQ visée est celle appariée à la feuille TLS observée (IDE-03-P13). |
| AMB-62 | Valeurs d'encodage non définies (role:u8, mode:u8) : FIL-02-P04 à P06 les traitent comme des octets d'un domaine fermé de valeurs bien formées ; les valeurs autres sont refusées par FIL-01-P06. |
| AMB-66 | Document .orion signé sur sa forme JCS : hors de ce lot (PROP-ENR) ; FIL-02 ne le couvre pas. |
| AMB-75 | Refus d'identifiant nul : population la plus défavorable, toutes les trames qui portent un identifiant (FIL-01-P07). |
| AMB-76 | « Clé WireGuard valide » : 32 octets décodés canoniquement (FIL-01-P03, P04) ; la validité algébrique n'est pas énoncée. |
| AMB-78 | Entiers JSON sous forme de tableau : non couverts ; seules les chaînes ont une représentation canonique énoncée (FIL-01-P03). |
| AMB-81 | Liaison des signatures : l'accord d'AUT-01 porte sur chaque champ signé, la gateway concluant sur Orion et Orion sur la gateway, sous honnete(p) pour la requête. |
| AMB-93 | Valeur 0 d'un mode : refusée par FIL-01-P06 (mode inconnu). |
| AMB-23 | Bornes [1, 45] incluses des deux côtés, jamais écrêtées (FIL-03-P01). |
| AMB-45 | Lecture retenue le 2026-12-24 (arbitrage de Fable après D-86) : le décodage ne vérifie que longueurs et formes (FIL-01-P05) ; chaque primitive a son contrôle avant emploi (FIL-01-P10 et P11), le contrôle FIPS 203 étant fait au rang 14, après la réservation. |
| CT-52 | Lecture retenue le 2026-12-24 : voir AMB-45. |
| AMB-38 | Aucun énoncé ne dépend du code public d'un refus. |
| AMB-01 | Séquence du handshake : pose, référence, lecture, preuve, confirmation (AUT-03-P01 à P04) ; le contenu du handshake relève d'ETAT-03. |
| AMB-02 | Instant de pose : retour de l'installation complète (OrionProfileInstalled partial = false) ; la référence est prise ensuite (AUT-03-P03). |
| AMB-03 | « Strictement postérieur » : newer(hv,rv,k) ; avec k = never, toute lecture non nulle suffit (AUT-03-P04). |
| AMB-05 | Même observation des deux côtés : non affirmée ; D-56 fixe pour Orion « aucun handshake » ou « inconnue », l'inconnue faisant échouer la preuve (AUT-03-P05). |
| AMB-26 | Trois numérotations d'étapes : les énoncés citent les sections du contrat, non les numéros d'étape, sauf §13 étape 4 pour les rangs. |
| AMB-89 | Deux attentes du commit : l'attente d'Orion (5 s, §4.5 ligne ajoutée par D-47, énoncée en AUT-03-P07 et P08 comme borne nommée, valeur non relue) et le délai laissé au client par la gateway (5 s informatif, aucun énoncé). |
| AMB-04 | Sans effet sur ces énoncés : la concurrence entre transactions d'un même pair relève d'ETAT-01. |
| CT-RPL09 | Le contrat ne lie pas la requête au canal TLS d'Orion (§8 : TLS n'est pas l'ancre PQ) : lecture retenue, AUT-01-P19 et la limite correspondante. |
<!-- END:ambiguites -->

## Limites

<!-- BEGIN:limites -->
- Non-vacuité de FIL-01-P10, P11 et P12 non montrée : FIL-01-E01, trace d'événements, n'affirme aucun de leurs prédicats.
- Rangs 12, 14 et 15 (D-86) : étages recopiés de PROP-FRA, énoncés portés par FRA-03-P07 à P09.
- Énoncés seulement : aucun modèle de protocole, aucun Tamarin ni TLC, aucun test Rust exécuté ; la falsifiabilité des mutations personnalisées n'est pas vérifiée par exécution.
- Les validateurs évaluent les énoncés d'événements sur des traces finies écrites à la main (matrice atteignabilités par propriétés, une trace par couple propriété et profil). Une trace ne démontre pas un énoncé ; les propriétés de fonction (conventions.exempt) ne sont pas évaluées. Ni le sens des énoncés ni les citations en paraphrase ne sont contrôlés.
- Forme forte non revendiquée : aucune propriété ne dit qu'aucun événement n'a lieu après la décision de révocation, le retrait ou not_after ; seules les lectures faites au point de contrôle sont revendiquées (R-09).
- RPL-09 (relais en temps réel vers la gateway nommée) : limite explicite. Le contrat ne revendique aucune liaison de la requête au canal TLS d'Orion et AUT-01 n'énonce pas s = s0. Il revendique l'accord complet sur chaque champ signé, gateway nommée comprise (AUT-01-P05, P09, P19). Un pair malveillant peut obtenir un challenge et le donner à Orion ; présenter la requête signée d'Orion à la gateway demande ensuite les deux clés TLS (gateway et client). Le cumul ADV-C-TLS plus ADV-G-TLS manque à adversary.yaml (R-04). AUT-01-E02 montre la trace ; elle ne contredit aucun énoncé.
- Vraies par construction ou constantes, gardées pour la couverture et non comme résultats : IDE-04-P09 (définition de fpr), FIL-02-P02 et P07, AUT-02-P04 et P11, IDE-03-P15, IDE-02-P07 en partie.
- Écart (a), CLOS par D-60 : le contrat a été corrigé pour décrire l'encodage servi (commits 1c2d9f09 et 71548d0d, absents de la branche de ce lot, lus par git show et dans le fichier courant de la branche de vérification). Le §8 corrigé signe la clé WireGuard et l'empreinte sous leur texte canonique précédé d'une longueur u32 (text_key, text_hash) dans le certificat PQ, la requête et la réponse, et garde 32 octets décodés pour la libération dans le tunnel, l'invitation et la demande d'enrôlement ; l'engagement HMAC est signé sous son texte hexadécimal ; le §10.2 corrigé emploie K_O et K_H en texte avec longueur u16. Les fiches de FIL-02, AUT-01-P20 et P21 citent ce texte en paraphrase (R-06) ; le fichier du contrat présent dans cette branche est antérieur à la correction, et l'empreinte du contrat en tête du .md est celle de cette branche.
- Écart (b), fiche D-65 : PqCertificate::verify (messages.rs:70-118) ne contrôle pas la durée maximale de 825 jours du §3.4 (appliquée à l'émission seulement) ; il exige not_after > not_before, plus strict que le contrat.
- static_psk : chaque fiche dit si elle est énonçable (NV-01, NV-02). Les énoncés d'Orion supposent un profil static_psk côté Orion (NV-02), probablement inatteignable par l'import : population possiblement vide.
- Rust : ancres lues à f9555c87 pour les fiches « examinée » seulement ; aucun test exécuté ; les fiches sans ancre sont « non_examinée ».
- Écart (c), fiche D-66 : la vérification de la réponse prend la branche auto-signée dès que issuer = subject (messages.rs:354-360), quelles que soient les ancres visées, et l'épinglage d'Orion fait de même même avec un bloc de confiance (orion-core config.rs:371-374). La seule borne est l'égalité avec la feuille visée (messages.rs:387-392). Qu'un état de confiance ne puisse jamais contenir une feuille auto-signée n'est pas vérifié. Contraire au §3.4.
- Écart (d), CORRIGÉ : fiche D-62 (main 1814ac45, branche de vérification ca553795, absents de la branche de ce lot, lus par git show --stat). Un certificat révoqué ou remplacé, encore épinglé dans network.toml, était admis jusqu'au commit, release compris ; le correctif fait passer ces chemins par l'identité enregistrée au registre. Le correctif n'a pas été relu ni rejoué par ce lot. Les énoncés suivent le contrat (IDE-03-P02, P03, P05, P06, P07, IDE-02), les verdicts restent ouverts.
- Doublons connus : AUT-01-P01 à P07 découpent un seul accord ; AUT-01-P09 = P05 plus FRA-02-P04 ; AUT-01-P10 et P18 = FRA-03-P01 ; AUT-02-P01 et P02 = FRA-03-P02 ; AUT-02-P08 et P09 = FRA-03-P04 ; AUT-01-P20 et P21 recoupent FIL-02-P04 et P05. Les lots de preuve emploient lemma_groups.
- Les traces évaluées sont en ml_kem : aucune trace static_psk.
- Profils hors du noyau de 19 (catalogue l. 101, règle de sortie exit_rule, SR-02) : ADV-CA-TLS, ADV-OOB, ADV-CA-PQ et ADV-ISSUER-PQ sont nommés dans les tables de compromission et ne sont pas ajoutés au noyau (R-05) ; aucun lot n'a à les modéliser hors des fiches qui les revendiquent.
- §10.2 (info HKDF) : non énoncé par FIL-02 ; transmis à PROP-CLE.
- IDE-02-P06 compare les attributions lues à l'entrée et à l'échec du rechargement refusé. Une application partielle, avec ou sans PeerAdmitted, rend l'énoncé faux.
- AUT-03-P10 : HandshakeStarted et HandshakeCompleted n'ont pas d'identifiant commun ; l'appariement du début et de la fin d'un même échange revient au modèle. Sans la remise à zéro du pair à la pose (C-12.3-61), un début postérieur à la pose pourrait masquer l'achèvement d'un échange antérieur.
- IDE-01-P08, P09, IDE-03-P10, P12, P13, P14 : l'état est celui lu pour la tentative. Un retrait, une révocation ou une activation enregistrés après cette lecture ne sont vus qu'à la tentative suivante, même si la tentative ouvre encore des connexions ; le contrat le permet (D-42). Les énoncés n'exigent pas que la lecture précède la connexion, seulement l'événement observé.
- IDE-02-P06 dépend de H-RELOAD-SER, hypothèse proposée par ce lot, non admise et absente de hypotheses.yaml (proposed_hypotheses). Le contrat ne donne qu'un sérialiseur par pair (§11.1) : sans l'hypothèse, le commit de la génération d'un autre pair pendant le rechargement suffit à rendre l'énoncé faux. L'instantané d'échec est pris quand le rechargement a fini de modifier l'état, avant NetworkConfigReloadFailed.
- att(s) relie une connexion d'Orion à sa tentative par définition : aucun événement d'events.yaml ne porte à la fois la connexion et la tentative, et un modèle qui rattacherait une connexion à une tentative close satisferait les six fiches à tort. Seule l'unicité de l'identifiant est énoncée (IDE-03-P16). Transmis à SPEC-EVENTS.
- Tentatives concurrentes d'un même profil : le contrat ne les interdit pas en toutes lettres. Dans le code d'Orion la boucle des essais est séquentielle, mais VpnController::connect interrompt la tâche en cours sans attendre sa fin (abort_task) : deux boucles peuvent se chevaucher brièvement. Les six fiches qui lisent l'état par att(s) et IDE-03-P16 restent vraies avec des tentatives concurrentes (cas REG-R4d). AUT-03-P08 a été réexaminée sous cette concurrence et affaiblie (R-15, cas REG-R5a à REG-R5h).
- Lectures de l'état d'Orion dans les traces : une seule par tentative, placée après OrionNegotiationStarted et avant la première connexion, comme le code (key_negotiation.rs:1203-1206, une lecture de gateway_trust par appel de prepare_for_profile_via). Les lectures aux points pt_request et pt_response que la migration mécanique de la ronde 4 avait gardées sont retirées de 39 traces (132 lignes) : leurs instantanés avaient les mêmes faits que celui de la lecture gardée. Aucune trace ne porte plus d'une lecture par tentative ; seuls les cas REG-R4e la placent, à dessein, après l'événement. Le contrat n'interdit pas d'autres lectures : un modèle qui en ferait reste couvert par les six fiches, qui exigent une lecture favorable de la tentative avant l'événement.
- AUT-03-P08 ne dit rien d'une tentative de raison connect ou repair commencée après une attente de commit expirée : ces deux démarrages passent par VpnController::connect (controller.rs, connect et renegotiate_on_stale_handshake), qui n'attend pas la tâche qu'il interrompt. Le chevauchement est déduit de la lecture du code, non reproduit à l'exécution. events.yaml ne ferme pas la liste des raisons (connect, retry, renewal, repair sont des littéraux de ce lot) et NegotiationAttemptFailed ne porte que le profil et le numéro : l'échec d'une autre boucle au même numéro satisfait l'énoncé ; un identifiant de tentative sur NegotiationAttemptFailed le fermerait (transmis à SPEC-EVENTS).
<!-- END:limites -->

## Réserves transmises

<!-- BEGIN:reserves -->
| Destinataire | Réserve transmise |
| --- | --- |
| PROP-ETAT | ETAT-03 reste le côté gateway (handshake du candidat avant commit signé). Le côté Orion est porté par AUT-03 (P04, P10). Aucune hypothèse H-ETAT03-* n'est importée ; le contenu candidat de B09 (IMP-01 plus IMP-02 plus HYP-09) ne doit pas être équivalent à ETAT-03. FIL-01, clause C05 « rejeté avant mutation du slot » : à énoncer sous ETAT-01 et à faire porter par TLA-01 ; énoncé proposé : SlotReserved(p,t,…)@i précédé de TlsFingerprintResolved, RequestReceived et RequestChecksPassed(ranks_1_12) de la même connexion du pair p. |
| PROP-ENR | FIL-02 : octets signés des invitations, demandes et document .orion (§15.3, AMB-66) non couverts ici. |
| PROP-CLE | CLE-01 : le §10.2 corrigé par D-60 emploie K_O et K_H en texte avec longueur u16, comme le code ; l'écart (a) est clos. À relire sur le contrat corrigé à la fusion. |
| PROP-OBS | OBS-01 : le message de refus d'un doublon d'empreinte nomme les deux clés WireGuard (config.rs) ; codes publics de refus non énoncés. |
| FIX-01 | Écart (b), fiche D-65 : durée de 825 jours non contrôlée à la vérification ; écart (c), fiche D-66 : branche auto-signée prise dès issuer = subject, à la réponse et à l'épinglage ; test à écrire : un rejeu du challenge d'une autre connexion qui atteint la gateway. L'écart (a) est clos par D-60 (contrat corrigé). |
| FIX-02 | Écart (d) : corrigé, fiche D-62 (main 1814ac45, branche de vérification ca553795). Rien à transmettre de plus ; le correctif n'a pas été relu par ce lot. |
| SPEC-EVENTS | events.yaml : commit_wait (attente du commit par Orion, §4.5) manque à la liste des temporisateurs décrite par TimerExpired ; AUT-03-P07 et P08 l'emploient. OrionGenerationSwitched sert aussi à la promotion de la feuille gateway sans champ qui distingue les deux (IDE-03-P08 le fait par le prédicat client_leaf_switch). |
| SPEC-EVENTS | HandshakeStarted et HandshakeCompleted n'ont pas d'identifiant d'échange commun ; AUT-03-P10 en a besoin pour dire que le handshake achevé a commencé après la pose. |
| SPEC-EVENTS | SG-7 : OrionNegotiationStarted et OrionTrustStateRead ont besoin d'un identifiant unique de tentative (argument attempt), porté d'abord par OrionNegotiationStarted ; attempt_no recommence à chaque séquence et ne suffit pas. Aucune connexion ne figure dans la lecture : elle précède toute connexion et en sert plusieurs. Aucun événement ne relie une connexion d'Orion à sa tentative : att(s) reste une fonction du modèle ; un événement d'ouverture de connexion par Orion portant la connexion et la tentative la rendrait observable. GatewayTrustStateRead a besoin des points pt_reload_entry et pt_reload_failed. |
| SPEC-HYPOTHESES | H-RELOAD-SER, hypothèse proposée par ce lot et absente de hypotheses.yaml : « Entre l'instantané d'entrée (pt_reload_entry) et l'instantané d'échec (pt_reload_failed) d'un rechargement refusé, aucune opération autre que ce rechargement ne modifie les attributions d'empreintes TLS et PQ aux pairs ». Le contrat ne donne qu'un sérialiseur par pair (§11.1). À inscrire et à instruire, ou à refuser ; IDE-02-P06 en dépend. Énoncé, garanties et non-circularité : proposed_hypotheses de prop-ide.yaml. |
| SPEC-EVENTS | Correction recommandée à events.yaml : NegotiationAttemptFailed ne porte que le profil et le numéro ; lui ajouter l'identifiant de tentative (attempt) fermerait la limite d'AUT-03-P08. Échéance : avant les modèles qui portent AUT-03. |
| SPEC-EVENTS | Correction recommandée à events.yaml : fermer la liste des raisons d'OrionNegotiationStarted (connect, retry, renewal, repair, littéraux de ce lot ; la réparation par handshake vieilli passe par VpnController::connect) ; relier une connexion à sa tentative (att(s) n'est qu'une fonction de convention). Échéance : avant les modèles qui portent AUT-03 et IDE-03. |
| SPEC-EVENTS | Correction recommandée à events.yaml : points de lecture d'OrionTrustStateRead (le code ne lit qu'une fois par tentative, avant la première connexion ; ce lot n'emploie plus que pt_conn côté Orion) ; arguments target, timestamp, req de RequestAccepted et req de RequestReceived, point d'horloge freshness(s) par connexion (event_additions de PROP-FRA) ; aucun événement pour une trame partielle ni pour la seconde trame de requête ; liste fermée des étages de refus (conventions.stages), dont confirmation au sens du §11.3. Échéance : avant le premier modèle FRA (B20). |
| PROP-SCHEMA | Correction recommandée à schema.yaml : décrire les clés proposed_hypotheses (X-27) et conventions.never_reached (X-25), que check_props.py contrôle déjà. Échéance : B16. |
<!-- END:reserves -->
