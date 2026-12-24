---
task: PROP-FRA
batch: B15
repo_sha: f9555c87b8919d4e8501dc6d81796dda72ae5380
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: a73f01eb491ff58d6fb36f3b7211c1059c224515}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/specification/MODEL-SEMANTICS.md, git_blob_or_sha256: 48687c4d602eba04f0573ab38ab853d1ce89b1a0}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/reference/spec-gate/spec-gate.yaml, git_blob_or_sha256: 65a6a932c5647198e0881002705f7a655187e000}
  - {path: formal/specification/audit/aud-gate/gate.yaml, git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d}
  - {path: formal/specification/audit/aud-05/ambiguities.yaml, git_blob_or_sha256: e13269000774f3537ba8c8baaba67d973a25991d}
  - {path: formal/properties/prop-schema/schema.yaml, git_blob_or_sha256: 79e8031e9fbb38b41fa738730a757b6f1c32cbe4}
  - {path: formal/properties/prop-schema/mutation-lot.yaml, git_blob_or_sha256: 9d2c0f05d27aa80b170c9ce5f8339b318983128e}
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: 8ea742f24081963318f667a6fa828315ee53bdee}
  - {path: formal/governance/CORRECTIONS.md, git_blob_or_sha256: da4add76381e04372d5f948eee1ec88853f4ac21}
  - {path: formal/specification/reference/spec-state/state.yaml, git_blob_or_sha256: c44c4718ead899e3e7e22f7e77c50fbe8e9d8651}
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}
  - {path: formal/specification/reference/spec-adversary/adversary.yaml, git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27}
  - {path: formal/specification/reference/spec-interfaces/interfaces.yaml, git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3"
command: python3 -B -I formal/properties/prop-fra/check_props.py
bounds: n/a (énoncés de propriétés ; aucun outil de preuve, aucun build, aucun test Rust)
verdict: ouverte
limits: >-
  Aucun modèle exécuté. Un évaluateur fini contrôle les énoncés sur des traces d'exemple (X-23 à X-25) ; il ne prouve rien sur le modèle complet et ne contrôle pas l'effet réel des mutations.
  Contrat lu par sections (§4.5, §5.3, §6, §7, §8, §9.1, §11, §12.3, §12.5, §13, §17) et non en entier.
  Rust lu seulement aux ancres citées.
reviewer: à désigner
artifacts: []
---

# PROP-FRA : propriétés élémentaires de fraîcheur et de rejeu (B15)

Décomposition de `FRA-01` à `FRA-04`. Le registre qui fait foi est
[`prop-fra.yaml`](prop-fra.yaml) ; les blocs ci-dessous en sont engendrés par
`check_props.py --write`, qui les compare à chaque contrôle. Ce lot énonce :
il n'établit rien.

Lecture des énoncés : `Evenement(args)@i` est un événement d'`events.yaml` à
l'instant `i` ; les arguments après `;` sont ajoutés au fait de modèle
(révision R-02) ; dans un fait de vérification, `(t,c)` sont ceux que porte
l'objet signé reçu ; `g` gateway, `p` pair, `s` connexion, `c` challenge, `t`
transaction, `m` mode, `b` démarrage, `req` terme signé de la requête,
`tgt` gateway désignée, `ts` horodatage signé, `τ` temps monotone de la
gateway.

## Conventions du registre (clé `conventions`)

<!-- BEGIN:conventions -->
- `honnete(p)` : le poste d'Orion du pair p exécute le protocole sans corruption : ni son hôte ni sa clé ML-DSA ne sont à l'adversaire. Les événements d'Orion de la liste ci-dessous ne sont émis que pour un pair honnête. Ce qu'un pair corrompu, ou un adversaire qui détient la clé ML-DSA de p, signe n'émet aucun événement d'Orion : cela n'apparaît que comme AdversaryMessageInjected ou comme message reçu par la gateway (RequestReceived, ConfirmationReceived). Un énoncé qui exige un événement d'Orion est restreint à honnete(p), ou a un événement d'Orion dans son antécédent.
- Profils exclus (p n'est pas honnête) : ADV-PEER, ADV-C-MLDSA, ADV-C-TLS-MLDSA, ADV-IMP-04.
- Profils conservés (p reste honnête) : ADV-NET, ADV-NET-L, ADV-FAULT, ADV-TRUST, ADV-C-TLS, ADV-C-WG, ADV-G-TLS, ADV-G-MLDSA, ADV-GW-ALT, ADV-HNDL, ADV-KEM-SS, ADV-PSK-NEG, ADV-PSK-STATIC, ADV-REQ, ADV-ENR.
- Événements d'Orion : AttemptBudgetExhausted, AttemptBudgetRestored, CandidateDerivedAtOrion, ChallengeRequested, ChallengeVerifiedByOrion, ChannelAuthenticatedAtOrion, CommitReceivedByOrion, CommitVerifiedByOrion, ConfirmationSent, EnrollmentDocumentImported, EnrollmentRequestCreated, HandshakeReadByOrion, NegotiationAttemptFailed, OperatorAnchorPinned, OrionDeclaredUp, OrionDisconnectRequested, OrionFloorElevationDispatched, OrionGenerationSwitched, OrionHandshakeProofEvaluated, OrionInstallCallIssued, OrionInstallReturned, OrionNegotiationEnded, OrionNegotiationStarted, OrionPoseReferenceTaken, OrionPskExpired, OrionReceiptStored, OrionReleaseOutcomeUnknown, OrionRestoreFailed, OrionRollbackTriggered, OrionSecretZeroized, OrionTrustStateRead, OrionTrustStateUpdated, ReleaseRequestedByOrion, RenegotiationTriggered, RequestSent, ResponseVerifiedByOrion, RetryScheduled, StaleHandshakeDetectedByOrion.
- Variable libre déclarée : m. Fonctions de modèle : ident, chal, ts_of, fresh, τ, wall, freshness.
- Constantes littérales admises : quic, request, response, confirmation, commit, challenge_request, gateway, wall, challenge_validity, accepted, rejected, u64, committed_ml_kem, previous, ml_kem, static_psk.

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

## Couverture clause par clause

<!-- BEGIN:couverture -->
| Obligation | Clause | Texte du catalogue | Propriétés | Note |
| --- | --- | --- | --- | --- |
| FRA-01 | C01 | Le challenge est frais | FRA-01-P01 |  |
| FRA-01 | C02 | spécifique à la connexion | FRA-01-P02 |  |
| FRA-01 | C03 | unique pour elle | FRA-01-P03 |  |
| FRA-01 | C04 | détruit à expiration, au refus ou à la fermeture selon la phase | FRA-01-P04, FRA-01-P05, FRA-01-P06, FRA-01-P07 | Après consommation, la fermeture ou l'échéance ne porte plus sur le challenge mais sur la transaction : rollback (ETAT-05, PROP-ETAT). |
| FRA-01 | C05 | Une nouvelle demande ne rafraîchit ni le challenge ni l'échéance absolue | FRA-01-P03, FRA-01-P08 |  |
| FRA-02 | C01 | Chaque challenge autorise au plus une acceptation | FRA-02-P02 |  |
| FRA-02 | C02 | La consommation est atomique même sous concurrence | FRA-02-P01, FRA-02-P06, FRA-02-P09 | P01 : unicité de la consommation ; P06 : ordre avant l'acceptation ; P09 : avant tout contrôle et destruction à la fin refusée. |
| FRA-02 | C03 | Une requête enregistrée reste inutilisable sur une autre connexion | FRA-02-P03, FRA-02-P07, FRA-02-P08 |  |
| FRA-02 | C04 | sur une autre gateway | FRA-02-P04, FRA-02-P07 | L'égalité de la gateway désignée avec celle qu'Orion a choisie relève d'AUT-01 (PROP-IDE). |
| FRA-02 | C05 | ou après redémarrage | FRA-02-P05, FRA-02-P07 |  |
| FRA-02 | C06 | indépendamment du cache secondaire | FRA-02-P07 | Aussi porté par la portée « cache absent » de P01, P02 et P04. |
| FRA-03 | C01 | Une réponse | FRA-03-P01 |  |
| FRA-03 | C02 | une confirmation | FRA-03-P02 |  |
| FRA-03 | C03 | un commit ne peut servir dans une autre transaction | FRA-03-P04 |  |
| FRA-03 | C04 | Vérifier les liaisons à chaque réception | FRA-03-P01, FRA-03-P02, FRA-03-P03, FRA-03-P04, FRA-03-P05, FRA-03-P06, FRA-03-P08, FRA-03-P09 | Réception de la requête par la gateway : FRA-02, sauf les contrôles des rangs 14 et 15 (P08, P09). |
| FRA-03 | C05 | y compris à travers une rotation ou un renouvellement | FRA-03-P02, FRA-03-P04, FRA-03-P07 | Portées à rotation et renouvellement ; atteignabilité FRA-03-E02 ; renouvellement par le tunnel en P07 (FRA-03-E03). |
| FRA-04 | C01 | Les horodatages signés restent soumis à la fenêtre et aux bornes arithmétiques de la v5 | FRA-04-P01, FRA-04-P02, FRA-04-P03 | Seule la requête de négociation porte un horodatage ; les horodatages d'enrôlement relèvent d'ENR. |
| FRA-04 | C02 | L'anti-rejeu dépend du challenge | FRA-04-P04 |  |
| FRA-04 | C03 | y compris lorsque plusieurs messages sont encore dans la fenêtre temporelle | FRA-04-P04 |  |
<!-- END:couverture -->

## Propriétés et atteignabilités

<!-- BEGIN:proprietes -->
### FRA-01

#### FRA-01-P01 : Chaque émission tire un challenge neuf.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-12, MEN-09. Lots porteurs : TLA-02, TAM-05.
Contrat : §6.1 règle 1.
Adversaire : ADV-NET. Obtient : sans objet : propriété sur les tirages honnêtes. Présente : sans objet : propriété sur les tirages honnêtes.

```text
∀ g,g',s,s',b,b',p,p',c,i,j. ChallengeIssued(g,s,c,b,p)@i ∧ ChallengeIssued(g',s',c,b',p')@j ⇒ i = j
```

- Portée : deux gateways, deux connexions par gateway, un redémarrage.
- Trace nominale : Deux ChallengeIssued sur deux connexions, avec deux valeurs distinctes.
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)) ; HC-10 (l'état du DRBG n'est pas dupliqué par une restauration d'instantané).
- Atteignabilité : FRA-01-E01.
- Réfutation : Deux ChallengeIssued à des instants distincts portent la même valeur : valeur mise en cache par pair ou par démarrage, ou compteur remis à zéro au redémarrage.
- Mutation : La gateway émet la valeur tirée au démarrage (ou par pair) au lieu de tirer à chaque émission. Attendu : FRA-01-P01 contredite ; FRA-01-E01 reste atteinte.
- Rust : non_examinée. À établir (random_challenge, fournisseur d'aléa).

#### FRA-01-P02 : Un challenge n'est consommé que sur la connexion qui l'a émis.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TLA-02, TAM-05.
Contrat : §6.1 règle 3.
Adversaire : ADV-PEER. Obtient : le challenge de sa propre connexion s (il est admis, avec ses propres clés). Présente : ce challenge dans une requête sur sa connexion s' (clé TLS propre).

```text
∀ s,c,t,i. ChallengeConsumed(s,c,t)@i ⇒ ∃ g,b,p,j. ChallengeIssued(g,s,c,b,p)@j ∧ j < i
```

- Portée : deux gateways, deux connexions par gateway.
- Trace nominale : ChallengeIssued puis ChallengeConsumed sur la même connexion.
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-01-E01.
- Réfutation : Un ChallengeConsumed sur s d'un challenge émis seulement sur une autre connexion s'.
- Mutation : Table de challenges globale à la gateway au lieu d'un état de connexion. Attendu : FRA-01-P02 contredite par une consommation sur une connexion étrangère.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:409`, `crates/aether-key-negotiation/src/server.rs:703`). L'attente est une Option locale à la tâche de la connexion, lue par consume_challenge.

#### FRA-01-P03 : Une connexion reçoit un seul challenge ; une seconde demande n'en émet pas.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23, MEN-09. Lots porteurs : TLA-02, TAM-05.
Contrat : §6.1 règle 3.
Adversaire : ADV-PEER. Obtient : rien : il n'a pas besoin de requête. Présente : deux challenge_request sur la même connexion.

```text
∀ g,s,c,c',b,b',p,p',i,j. ChallengeIssued(g,s,c,b,p)@i ∧ ChallengeIssued(g,s,c',b',p')@j ⇒ i = j ∧ c = c'
```

- Portée : une connexion, deux demandes de challenge.
- Trace nominale : x
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-01-E03.
- Réfutation : Deux ChallengeIssued sur la même connexion.
- Mutation : La seconde demande remplace le challenge vivant au lieu de fermer la connexion (comportement v4). Attendu : FRA-01-P03 contredite.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:433`). Compteur challenge_requests ; la seconde demande reçoit protocol.

#### FRA-01-P04 : Une requête acceptée a consommé son challenge avant l'expiration.

Natures : État, Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TLA-02, TIM-01.
Contrat : §6.1 règle 4, §13 étape 4.
Adversaire : ADV-PEER. Obtient : sa propre requête, signée avec ses propres clés. Présente : la requête après 45 s sur la connexion du challenge.

```text
∀ g,p,s,c,t,m,i,k,e. RequestAccepted(g,p,s,c,t,m;_,_,_)@i ∧ ChallengeConsumed(s,c,t)@k ∧ TimerExpired(challenge_validity,gateway,s)@e ⇒ k < e
```

- Portée : une connexion, une transaction, minuterie de validité du challenge libre de tirer à tout instant après sa borne.
- Trace nominale : ChallengeConsumed puis RequestAccepted ; TimerExpired, s'il tire, tire ensuite.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)) ; HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Atteignabilité : FRA-01-E02.
- Réfutation : TimerExpired(challenge_validity) précède la consommation d'une requête ensuite acceptée.
- Mutation : Retirer le contrôle d'échéance à la consommation. Attendu : FRA-01-P04 contredite ; FRA-01-P05 aussi dans le modèle temporel.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:411`, `crates/aether-key-negotiation/src/server.rs:703`). consume_challenge retire la valeur puis refuse si l'échéance est passée ; l'échéance est armée avant la boucle de lecture, donc avant l'émission (conforme depuis D-90).

#### FRA-01-P05 : Au plus 45 secondes entre l'émission du challenge et la consommation d'une requête acceptée.

Natures : Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TIM-01.
Contrat : §4.5, §6.1 règle 4.
Adversaire : ADV-PEER. Obtient : sa propre requête, signée avec ses propres clés. Présente : la requête après 45 s sur la connexion du challenge.

```text
∀ g,p,s,c,t,m,b,i,j,k. RequestAccepted(g,p,s,c,t,m;_,_,_)@i ∧ ChallengeConsumed(s,c,t)@k ∧ ChallengeIssued(g,s,c,b,p)@j ⇒ τ(k) - τ(j) ≤ 45 s
```

- Portée : une connexion ; horloge monotone de la gateway, suspension comprise.
- Trace nominale : ChallengeIssued, ChallengeConsumed après moins de 45 s, RequestAccepted.
- Hypothèses : HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Atteignabilité : FRA-01-E02.
- Réfutation : Une trace temporisée où la consommation d'une requête acceptée suit l'émission de plus de 45 s.
- Mutation : Retirer l'invariant de localité de 45 s, ou faire repartir l'échéance à la réception de la requête. Attendu : FRA-01-P05 contredite.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/lib.rs:85`). CHALLENGE_VALIDITY = 45 s ; comparaison Instant::now() > deadline.

#### FRA-01-P06 : Après un refus sur une connexion, aucune requête n'y est acceptée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-23. Lots porteurs : TLA-02, TAM-05.
Contrat : §6.1 règle 7, §13 étape 4.
Adversaire : ADV-PEER. Obtient : une requête invalide, puis une requête valide qu'il signe lui-même. Présente : la seconde requête sur la connexion déjà refusée.

```text
∀ g,p,s,c,t,m,st,code,why,i,j. RequestRejected(s,st,code,why)@i ∧ RequestAccepted(g,p,s,c,t,m;_,_,_)@j ⇒ j < i
```

- Portée : une connexion, deux messages de requête, un refus à n'importe quel rang (dont second challenge_request et mauvais challenge).
- Trace nominale : RequestRejected puis une seconde requête présentée et non acceptée (FRA-01-E03).
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-01-E03, FRA-01-E06.
- Réfutation : RequestRejected(s) suivi de RequestAccepted sur la même connexion.
- Mutation : Le refus laisse la connexion ouverte et le challenge vivant. Attendu : FRA-01-P06 contredite.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:480`). Refus de consume_challenge suivi de drain_then_close.

#### FRA-01-P07 : Après la fermeture de la connexion, son challenge n'est plus consommé.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TLA-02.
Contrat : §6.1 règle 4.
Adversaire : ADV-NET. Obtient : aucun objet : il coupe ou laisse perdre la connexion (CAP-NET-01). Présente : une trame déjà en vol au moment de la fermeture.

```text
∀ s,by,kind,c,t,i,j. QuicConnectionClosed(s,by,kind)@i ∧ ChallengeConsumed(s,c,t)@j ⇒ j < i
```

- Portée : une connexion, fermeture par l'un des bouts ou par perte, requête encore en vol à la fermeture.
- Trace nominale : Émission, fermeture avant la requête, requête en vol non consommée (FRA-01-E04).
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-01-E04.
- Réfutation : Une requête en vol est consommée après la fermeture observée par la gateway.
- Mutation : Le challenge survit à la fermeture dans une table indexée par connexion. Attendu : FRA-01-P07 contredite.
- Rust : correspondance_proposée. La tâche handle_connection se termine avec la connexion et détruit l'Option.

#### FRA-01-P08 : Aucune demande ne repousse l'échéance absolue de 90 secondes.

Natures : Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TIM-01.
Contrat : §4.5, §6.1 règle 3.
Adversaire : ADV-PEER. Obtient : rien. Présente : des demandes de challenge et des trames répétées sur sa connexion.

```text
∀ g,p,s,c,t,m,i,j. NegotiationPermitAcquired(s)@j ∧ (RequestAccepted(g,p,s,c,t,m;_,_,_)@i ∨ ConfirmationReceived(s,t)@i) ⇒ τ(i) - τ(j) ≤ 90 s
```

- Portée : une connexion, demandes de challenge répétées et trames partielles admises.
- Trace nominale : NegotiationPermitAcquired, RequestAccepted puis ConfirmationReceived en moins de 90 s.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)) ; HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Atteignabilité : FRA-01-E05.
- Réfutation : Une acceptation ou une confirmation lue plus de 90 s après l'acquisition du permis.
- Mutation : Réarmer l'échéance absolue à chaque trame reçue. Attendu : FRA-01-P08 contredite.
- Rust : correspondance_proposée. Deadline::starting_now et MAX_CONNECTION_LIFETIME = 90 s (server.rs, transaction.rs, lib.rs).

#### FRA-01-E01 : Deux connexions émettent un challenge et l'une aboutit à une acceptation.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TLA-02, TAM-05.
Contrat : §13 étapes 3 et 4.
Adversaire : ADV-NET, ADV-PEER. Obtient : rien (adversaire inactif). Présente : rien.

```text
∃ g,p,s,s',c,c',b,t,i,j,k,l. ChallengeIssued(g,s,c,b,p)@i ∧ ChallengeIssued(g,s',c',b,p)@l ∧ s ≠ s' ∧ c ≠ c' ∧ ChallengeConsumed(s,c,t)@j ∧ RequestAccepted(g,p,s,c,t,m;_,_,_)@k ∧ i < j ∧ j ≤ k
```

- Portée : deux connexions.
- Trace nominale : 1. ChallengeRequested(s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. ChallengeIssued(g1,s2,c2,b1,p1) ; 4. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 5. RequestReceived(s1,t1;r1) ; 6. ChallengeConsumed(s1,c1,t1) ; 7. ClockRead(gateway,wall,1002,freshness(s1)) ; 8. RequestChecksPassed(s1,t1,ranks_1_12) ; 9. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 10. QuicConnectionClosed(s1,orion,clean) ; 11. QuicConnectionClosed(s2,gateway,idle)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-01-E02 : Acceptation dans le délai ; sur une autre connexion, expiration du challenge, requête enregistrée présentée puis refusée au rang 1 (étage challenge).

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TLA-02, TIM-01.
Contrat : §6.1 règle 4.
Adversaire : ADV-PEER. Obtient : sa propre requête, qu'il garde pendant plus de 45 s. Présente : la requête sur une seconde connexion dont le challenge a expiré (origine : sa propre session).

```text
∃ code,why,g,p,s,s',c,c',b,t,i,j,k,e,x,o,y,r,l. ChallengeIssued(g,s,c,b,p)@i ∧ ChallengeConsumed(s,c,t)@j ∧ RequestAccepted(g,p,s,c,t,m;_,_,_)@k ∧ TimerExpired(challenge_validity,gateway,s)@e ∧ ChallengeIssued(g,s',c',b,p)@x ∧ TimerExpired(challenge_validity,gateway,s')@o ∧ AdversaryMessageInjected(quic,request,s)@y ∧ RequestReceived(s',t;_)@r ∧ RequestRejected(s',challenge,code,why)@l ∧ j ≤ k ∧ k < e ∧ x < o ∧ o < y ∧ y < r ∧ r < l
```

- Portée : deux connexions.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) tau=0 ; 2. RequestReceived(s1,t1;r1) tau=1 ; 3. ChallengeConsumed(s1,c1,t1) tau=1 ; 4. ClockRead(gateway,wall,1002,freshness(s1)) tau=1 ; 5. RequestChecksPassed(s1,t1,ranks_1_12) tau=1 ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) tau=1 ; 7. TimerExpired(challenge_validity,gateway,s1) tau=46 ; 8. ChallengeIssued(g1,s2,c2,b1,p1) tau=47 ; 9. TimerExpired(challenge_validity,gateway,s2) tau=92 ; 10. AdversaryMessageInjected(quic,request,s1) tau=93 ; 11. RequestReceived(s2,t1;r1) tau=93 ; 12. RequestRejected(s2,challenge,none,expired) tau=93 ; 13. QuicConnectionClosed(s2,gateway,rejected) tau=93
- Hypothèses : HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-01-E03 : Un pair malveillant émet une seconde demande de challenge, refusée ; une requête injectée après le refus n'est pas reçue.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23, MEN-09. Lots porteurs : TLA-02, TAM-05.
Contrat : §6.1 règles 3 et 7.
Adversaire : ADV-PEER. Obtient : rien. Présente : une seconde demande de challenge, puis une requête, sur la même connexion (origine : sa propre session).

```text
∃ g,p,s,c,b,code,why,a,i,a2,j,k. AdversaryMessageInjected(quic,challenge_request,s)@a ∧ ChallengeIssued(g,s,c,b,p)@i ∧ AdversaryMessageInjected(quic,challenge_request,s)@a2 ∧ RequestRejected(s,protocol,code,why)@j ∧ AdversaryMessageInjected(quic,request,s)@k ∧ a < i ∧ i < a2 ∧ a2 < j ∧ j < k
```

- Portée : une connexion.
- Trace nominale : 1. AdversaryMessageInjected(quic,challenge_request,s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. AdversaryMessageInjected(quic,challenge_request,s1) ; 4. RequestRejected(s1,protocol,none,second_challenge_request) ; 5. QuicConnectionClosed(s1,gateway,rejected) ; 6. AdversaryMessageInjected(quic,request,s1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-01-E04 : Une connexion se ferme avec une requête en vol.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TLA-02.
Contrat : §6.1 règle 4.
Adversaire : ADV-NET. Obtient : rien. Présente : aucune présentation : la connexion se ferme avant la lecture de la requête.

```text
∃ g,p,s,s0,c,b,t,by,kind,k0,j,k. honnete(p) ∧ ChallengeIssued(g,s,c,b,p)@k0 ∧ RequestSent(s0,t;c,_,_,m,_)@j ∧ QuicConnectionClosed(s,by,kind)@k ∧ k0 < j ∧ j < k
```

- Portée : une connexion.
- Trace nominale : 1. ChallengeRequested(o1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 4. QuicConnectionClosed(s1,network,lost)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-01-E05 : Une négociation complète tient sous 90 secondes.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TIM-01.
Contrat : §4.5.
Adversaire : ADV-PEER. Obtient : rien. Présente : rien.

```text
∃ g,p,s,c,t,i,j,k. NegotiationPermitAcquired(s)@i ∧ RequestAccepted(g,p,s,c,t,m;_,_,_)@j ∧ ConfirmationReceived(s,t)@k ∧ i < j ∧ j < k ∧ τ(k) - τ(i) ≤ 90 s
```

- Portée : une connexion ; les trames partielles et les demandes répétées n'ont pas d'événement dans events.yaml : le temps de modèle qui s'écoule entre deux événements les représente (limite déclarée).
- Trace nominale : 1. NegotiationPermitAcquired(s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestReceived(s1,t1;r1) ; 4. ChallengeConsumed(s1,c1,t1) ; 5. ClockRead(gateway,wall,1002,freshness(s1)) ; 6. RequestChecksPassed(s1,t1,ranks_1_12) ; 7. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 8. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 9. ResponseSigned(t1,ml_kem,30,86400;g1,c1) ; 10. ConfirmationReceived(s1,t1) ; 11. ConfirmationAccepted(p1,t1,c1,1) ; 12. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 13. QuicConnectionClosed(s1,gateway,clean)
- Hypothèses : HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-01-E06 : Une requête acceptée, puis une seconde requête sur la même connexion, refusée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23, MEN-09. Lots porteurs : TLA-02, TAM-05.
Contrat : §11.3 ; §6.1 règle 7 ; §20.1.
Adversaire : ADV-PEER. Obtient : sa propre requête acceptée. Présente : une seconde requête sur la même connexion.

```text
∃ g,p,s,c,b,t,t2,m,req,req2,code,why,i,r,j,k,r2,l. ChallengeIssued(g,s,c,b,p)@i ∧ RequestReceived(s,t;req)@r ∧ ChallengeConsumed(s,c,t)@j ∧ RequestAccepted(g,p,s,c,t,m;_,_,req)@k ∧ RequestReceived(s,t2;req2)@r2 ∧ RequestRejected(s,confirmation,code,why)@l ∧ i < r ∧ r ≤ j ∧ j < k ∧ k < r2 ∧ r2 < l
```

- Portée : une connexion, deux requêtes ; la seconde est une copie ou une autre requête signée sur la même connexion pendant l'attente de confirmation.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. RequestReceived(s1,t2;r2) ; 8. RequestRejected(s1,confirmation,none,unexpected_frame) ; 9. QuicConnectionClosed(s1,gateway,rejected)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FRA-02

#### FRA-02-P01 : Au plus une consommation de l'autorisation du challenge par émission honnête.

Natures : Unicité, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : §6.1 règles 2 et 5.
Adversaire : ADV-PEER. Obtient : sa propre requête signée avec ses propres clés. Présente : deux copies de cette requête, concurrentes, sur la même connexion.

```text
∀ s,c,t,t',i,j. ChallengeConsumed(s,c,t)@i ∧ ChallengeConsumed(s,c,t')@j ⇒ i = j ∧ t = t'
```

- Portée : une connexion, deux requêtes concurrentes portant le même challenge (contrôle et retrait entrelaçables) ; cache anti-rejeu absent du modèle.
- Trace nominale : Une émission suivie d'une consommation par la requête de la même connexion.
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E01, FRA-02-E02.
- Réfutation : Deux ChallengeConsumed du même challenge sur la même connexion (deux requêtes passées avant le retrait).
- Mutation : MUT-01 Attendu : FRA-02-P01 contredite ; FRA-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:703`). Option::take dans la tâche unique de la connexion.

#### FRA-02-P02 : Au plus une acceptation applicative par couple gateway-challenge.

Natures : Unicité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : Exemple FRA-02.
Adversaire : ADV-PEER. Obtient : sa propre requête signée req. Présente : req sur une autre connexion s' de sa propre clé TLS.

```text
∀ g,p,p',s,s',c,t,t',m,m',i,j. RequestAccepted(g,p,s,c,t,m;_,_,_)@i ∧ RequestAccepted(g,p',s',c,t',m';_,_,_)@j ⇒ i = j ∧ s = s' ∧ t = t'
```

- Portée : deux gateways, deux connexions chacune, un redémarrage ; cache anti-rejeu absent du modèle.
- Trace nominale : Une demande valide est acceptée une fois (FRA-02-E01) ; la seconde présentation du même challenge est refusée (FRA-02-E02).
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E01, FRA-02-E02.
- Réfutation : Deux RequestAccepted à des instants distincts pour le même couple gateway-challenge.
- Mutation : MUT-01 Attendu : FRA-02-P02 contredite par deux acceptations sur le même challenge.
- Rust : correspondance_proposée. consume_challenge puis handler.prepare ; l'acceptation applicative est la réservation sous le verrou.

#### FRA-02-P03 : Toute acceptation suit une émission du même challenge par cette gateway sur cette connexion.

Natures : Accord injectif, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : §6.1 (dernier alinéa).
Adversaire : ADV-PEER, ADV-GW-ALT. Obtient : un challenge tiré par une autre connexion ou par une autre gateway sous la même CA (ADV-GW-ALT : ses propres clés seulement). Présente : une requête portant ce challenge.

```text
∀ g,p,s,c,t,m,i. RequestAccepted(g,p,s,c,t,m;_,_,_)@i ⇒ ∃ b,j. ChallengeIssued(g,s,c,b,p)@j ∧ j < i
```

- Portée : deux gateways, deux connexions chacune, un redémarrage.
- Trace nominale : Émission puis acceptation sur la même connexion et la même gateway, pour le même pair.
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E01.
- Réfutation : Une acceptation sur (g,s) d'un challenge jamais émis par g sur s, ou émis pour un autre pair.
- Mutation : Accepter tout challenge connu d'une table partagée entre gateways ou connexions. Attendu : FRA-02-P03 contredite (aucune émission de ce challenge par g sur la connexion de l'acceptation) ; FRA-02-P08 reste établie si le c du fait accepté est le challenge consommé, égal à chal(req) : une seule des deux tombe.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:480`). La valeur attendue est celle que cette tâche a tirée.

#### FRA-02-P04 : La gateway qui accepte est celle que la requête acceptée désigne.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : §7.1, §13 étape 4 rang 4.
Adversaire : ADV-PEER, ADV-G-TLS, ADV-C-TLS. Obtient : ADV-PEER : sa propre requête désignant g1 ; relais : la clé TLS de g1 lui fait terminer la connexion d'Orion, la clé TLS du client lui ouvre une connexion vers g2 et lui livre le challenge de g2. Présente : la requête signée par Orion (ou par lui) sur la connexion de g2.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ tgt = ident(g)
```

- Portée : deux gateways d'identités distinctes sous la même CA, un pair admis sur les deux ; trace pair malveillant, trace de rotation et trace relais (ADV-G-TLS cumulé à ADV-C-TLS) ; cache absent.
- Trace nominale : Requête désignant g, acceptée par g.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E01, FRA-02-E04.
- Réfutation : Trois traces : (1) pair admis malveillant (ADV-PEER) qui signe, sur le challenge de g2, une requête désignant g1 ; (2) avec la rotation modélisée, un Orion honnête qui vise la feuille PQ suivante ou périmée, puis réessaie sur rejected (§13 étape 7) ; (3) relais : l'adversaire termine la connexion d'Orion avec la clé TLS de g1, obtient un challenge de g2 avec la clé TLS du client, et g2 accepte la requête qui désigne g1. La trace (3) est la seule qui nuit à un client honnête contre son intention.
- Mutation : MUT-02 Attendu : FRA-02-P04 contredite par l'une des trois traces de la réfutation ; FRA-02-P03 reste établie (le challenge reste local à la connexion) : l'attendu de mutation-lot.yaml MUT-02, qui nomme P03, est à corriger (réserve transmise).
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:65`). assert_addressed_to avant toute consultation de la table des pairs.

#### FRA-02-P05 : Après un redémarrage, seule une émission du nouveau démarrage permet une acceptation.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TLA-02.
Contrat : §6, §6.2.
Adversaire : ADV-PEER, ADV-FAULT. Obtient : sa propre requête enregistrée avant le redémarrage (instant libre, CT-27). Présente : la requête sur une connexion du nouveau démarrage.

```text
∀ g,p,s,c,t,m,b,i,k. RequestAccepted(g,p,s,c,t,m;_,_,_)@i ∧ ProcessStarted(g,b)@k ∧ k < i ⇒ ∃ b',j. ChallengeIssued(g,s,c,b',p)@j ∧ k < j ∧ j < i
```

- Portée : une gateway, un redémarrage, requête enregistrée avant et rejouée après ; cache vidé par le redémarrage.
- Trace nominale : Redémarrage, puis émission et acceptation dans le nouveau démarrage.
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)) ; HC-10 (l'état du DRBG n'est pas dupliqué par une restauration d'instantané).
- Atteignabilité : FRA-02-E03.
- Réfutation : Une acceptation après ProcessStarted d'un challenge émis avant lui.
- Mutation : Le challenge (et l'état de connexion) est persisté et relu au démarrage. Attendu : FRA-02-P05 contredite.
- Rust : correspondance_proposée. Le challenge n'est écrit nulle part ; il disparaît avec le processus.

#### FRA-02-P06 : La consommation par la transaction précède l'acceptation, et suit l'émission.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TLA-02.
Contrat : §6.1 règle 5, §13 étape 4 rang 1.
Adversaire : ADV-PEER. Obtient : sa propre requête. Présente : deux requêtes concurrentes sur la même connexion.

```text
∀ g,p,s,c,t,m,i. RequestAccepted(g,p,s,c,t,m;_,_,_)@i ⇒ ∃ b,j,k. ChallengeIssued(g,s,c,b,p)@j ∧ ChallengeConsumed(s,c,t)@k ∧ j < k ∧ k ≤ i
```

- Portée : une connexion, deux requêtes concurrentes, transitions non atomiques admises ; k = i permis si les deux événements partagent une transition.
- Trace nominale : ChallengeIssued, ChallengeConsumed, RequestAccepted.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E01.
- Réfutation : Une acceptation sans consommation par la même transaction, ou avant elle.
- Mutation : Déplacer la consommation après l'acceptation (contrôle de présence au rang 1, retrait à la réservation). Attendu : FRA-02-P06 contredite ; FRA-02-P02 aussi avec deux requêtes concurrentes.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:480`). consume_challenge précède validate et prepare.

#### FRA-02-P07 : Un terme de requête signé donné est accepté au plus une fois, tous domaines confondus.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-FRA-02, TAM-05.
Contrat : §6, §6.2, §8.2.
Adversaire : ADV-PEER, ADV-FAULT. Obtient : sa propre requête signée req (il connaît les octets qu'il signe). Présente : req sur une autre connexion, cache évincé ou vidé à un instant libre (ADV-FAULT).

```text
∀ g,g',p,p',s,s',c,c',t,t',m,m',tgt,ts,req,i,j. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ RequestAccepted(g',p',s',c',t',m';tgt,ts,req)@j ⇒ i = j
```

- Portée : deux gateways, deux connexions chacune, un redémarrage, rejeu à tout instant ; cache anti-rejeu absent du modèle ou vidé à un instant libre ; req est le terme signé complet ; aucun événement d'Orion requis : le cas d'un client honnête dont la requête est relayée est FRA-02-P08 et FRA-04-P04.
- Trace nominale : Une requête émise, acceptée une fois ; son rejeu atteint la gateway et échoue (FRA-02-E02).
- Hypothèses : HYP-02 (clé ML-DSA du client non divulguée (profil ADV-C-MLDSA exclu)) ; HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)) ; HC-10 (l'état du DRBG n'est pas dupliqué par une restauration d'instantané).
- Atteignabilité : FRA-02-E01, FRA-02-E02.
- Réfutation : La même requête signée est acceptée deux fois : sur une autre connexion, une autre gateway ou après un redémarrage, y compris par un pair malveillant qui rejoue sa propre requête (aucun événement d'Orion n'est requis).
- Mutation : La gateway ne compare plus le challenge présenté à celui de la connexion (défense réduite au cache et à l'horodatage, comme en v4). Attendu : FRA-02-P07 et FRA-02-P08 contredites dans la fenêtre de ±30 s ; FRA-02-P02 reste établie (le c des faits gateway est le challenge de la connexion, distinct d'une connexion à l'autre).
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:480`, `crates/heliosd/src/key_negotiation/protocol.rs:202`). La comparaison du challenge précède toute consultation du cache replay_set.

#### FRA-02-E01 : Une exécution honnête atteint la consommation et l'acceptation dans chaque mode.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : Exemple de décomposition FRA-02.
Adversaire : ADV-C-TLS, ADV-FAULT, ADV-G-TLS, ADV-GW-ALT, ADV-PEER. Obtient : rien (adversaire inactif). Présente : rien.

```text
∃ g,p,s,c,b,t,tgt,ts,req,i,j,k,l. honnete(p) ∧ ChallengeIssued(g,s,c,b,p)@i ∧ RequestSent(s,t;c,tgt,ts,m,req)@j ∧ ChallengeConsumed(s,c,t)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@l ∧ tgt = ident(g) ∧ i < j ∧ j < k ∧ k ≤ l
```

- Portée : une connexion, une transaction, aucune action adverse.
- Trace nominale : 1. ChallengeRequested(s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 4. RequestReceived(s1,t1;r1) ; 5. ChallengeConsumed(s1,c1,t1) ; 6. ClockRead(gateway,wall,1002,freshness(s1)) ; 7. RequestChecksPassed(s1,t1,ranks_1_12) ; 8. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 9. QuicConnectionClosed(s1,orion,clean)
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-02-E02 : Une requête déjà acceptée est réinjectée sur une autre connexion et refusée au rang 1.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : MEN-09.
Adversaire : ADV-FAULT, ADV-PEER. Obtient : la requête acceptée sur s, qu'il a signée lui-même. Présente : cette requête sur une autre connexion s' de sa propre clé TLS.

```text
∃ g,p,s,s',c,c',b,t,tgt,ts,req,code,why,i,j,k,r,l,x. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@j ∧ ChallengeIssued(g,s',c',b,p)@x ∧ AdversaryMessageInjected(quic,request,s)@k ∧ RequestReceived(s',t;req)@r ∧ RequestRejected(s',challenge,code,why)@l ∧ s ≠ s' ∧ c ≠ c' ∧ j < x ∧ x < k ∧ k < r ∧ r < l
```

- Portée : deux connexions de la même gateway ; l'origine du message injecté est la connexion s, sa destination est celle de RequestReceived.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. ChallengeIssued(g1,s2,c2,b1,p1) ; 8. AdversaryMessageInjected(quic,request,s1) ; 9. RequestReceived(s2,t1;r1) ; 10. RequestRejected(s2,challenge,none,other_challenge) ; 11. QuicConnectionClosed(s2,gateway,rejected) ; 12. QuicConnectionClosed(s1,gateway,clean)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-02-E03 : Une acceptation a lieu après un redémarrage de la gateway.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TLA-02.
Contrat : §12.5.
Adversaire : ADV-FAULT, ADV-PEER. Obtient : rien. Présente : rien : le redémarrage est exogène à instant libre (CT-27).

```text
∃ g,p,s,s',c,c',b,b',t,t',i,j,k,l,o. ChallengeIssued(g,s,c,b,p)@i ∧ RequestAccepted(g,p,s,c,t,m;_,_,_)@j ∧ ProcessStarted(g,b')@k ∧ ChallengeIssued(g,s',c',b',p)@l ∧ RequestAccepted(g,p,s',c',t',m;_,_,_)@o ∧ i < j ∧ j < k ∧ k < l ∧ l < o ∧ b ≠ b'
```

- Portée : une gateway, un redémarrage, une transaction avant et une après.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. QuicConnectionClosed(s1,gateway,clean) ; 8. ProcessStarted(g1,b2) ; 9. ChallengeIssued(g1,s2,c2,b2,p1) ; 10. RequestReceived(s2,t2;r2) ; 11. ChallengeConsumed(s2,c2,t2) ; 12. ClockRead(gateway,wall,1102,freshness(s2)) ; 13. RequestChecksPassed(s2,t2,ranks_1_12) ; 14. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1100,r2) ; 15. QuicConnectionClosed(s2,gateway,clean)
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-02-P08 : La requête acceptée porte le challenge de la connexion qui l'accepte.

Natures : Accord injectif, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : §6.1 règles 3 et 5, §7.1.
Adversaire : ADV-PEER. Obtient : sa propre requête, signée sur le challenge d'une connexion s1. Présente : cette requête sur une connexion s2 de sa propre clé TLS.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ chal(req) = c
```

- Portée : deux connexions d'un même pair sur une gateway, une requête signée sur l'une présentée sur l'autre ; c est le challenge de la connexion, chal(req) celui que porte la requête signée.
- Trace nominale : Une requête signée sur le challenge de s, acceptée sur s.
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E01, FRA-02-E02.
- Réfutation : Une requête signée sur le challenge d'une autre connexion (retenue, enregistrée ou jamais acceptée) est acceptée sur s.
- Mutation : La gateway ne compare plus le challenge présenté à celui de la connexion. Attendu : FRA-02-P08 contredite par une requête jamais acceptée auparavant, présentée sur une autre connexion ; FRA-02-P02 reste établie.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:703`, `crates/aether-key-negotiation/src/server.rs:716`). consume_challenge compare la valeur présentée à celle que cette tâche a tirée.

#### FRA-02-P09 : Aucun contrôle de la première requête reçue sur une connexion ne précède la consommation du challenge.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TLA-02.
Contrat : §6.1 règles 5 et 7, §13 étape 4 rang 1.
Adversaire : ADV-PEER. Obtient : rien. Présente : une requête invalide à chaque rang de 2 à 15, sur sa propre connexion.

```text
∀ s,t,r,i,ck,st,code,why,req. RequestReceived(s,t;req)@r ∧ (∄ t',r',req'. RequestReceived(s,t';req')@r' ∧ r' < r) ∧ r < i ∧ (RequestChecksPassed(s,t,ck)@i ∨ (RequestRejected(s,st,code,why)@i ∧ st ≠ challenge)) ⇒ ∃ c,j. ChallengeConsumed(s,c,t)@j ∧ r ≤ j ∧ j < i
```

- Portée : une connexion ; la première requête reçue sur cette connexion (les suivantes relèvent de FRA-01-P06) ; refus à chaque rang de 2 à 15 et hors étape 4 ; seul le refus du rang 1 (étage challenge) est exempté.
- Trace nominale : RequestReceived, ChallengeConsumed, RequestChecksPassed ; sur une autre connexion, RequestReceived, ChallengeConsumed, RequestRejected (signature).
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-02-E05.
- Réfutation : Un refus de rang 2 à 12 ou un succès des contrôles précède la consommation : la gateway consomme à la réservation (rang 13 ; rang 12 dans l'ancien texte) ou à l'acceptation.
- Mutation : Consommer le challenge au rang 13 (réservation) au lieu du rang 1 : contrôle de présence au rang 1, retrait à la réservation. Attendu : FRA-02-P09 contredite ; FRA-02-P01, P02 et P06 restent établies (la consommation reste atomique et précède l'acceptation) : c'est la lecture de D-10 que seule P09 porte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:480`, `crates/aether-key-negotiation/src/server.rs:509`). consume_challenge est appelé à la lecture de la requête, avant validate().

#### FRA-02-E04 : Relais : Orion vise g1, l'adversaire lui livre le challenge de g2 ; g2 refuse la requête qui désigne g1 (étage target).

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08. Lots porteurs : TAM-FRA-02, TAM-05, TLA-02.
Contrat : §7.1, §17.1.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-PEER. Obtient : par relais : la requête signée par Orion sur un challenge de g2 ; par pair malveillant : la sienne. Présente : cette requête, qui désigne g1, sur la connexion de g2.

```text
∃ g1,g2,p,s0,s2,c2,b,t,tgt,ts,req,code,why,a,i,j,r,k,l. honnete(p) ∧ ChallengeIssued(g2,s2,c2,b,p)@a ∧ RequestSent(s0,t;c2,tgt,ts,m,req)@i ∧ tgt = ident(g1) ∧ g1 ≠ g2 ∧ s0 ≠ s2 ∧ AdversaryMessageInjected(quic,request,s0)@j ∧ RequestReceived(s2,t;req)@r ∧ ChallengeConsumed(s2,c2,t)@k ∧ RequestRejected(s2,target,code,why)@l ∧ a < i ∧ i < j ∧ j < r ∧ r ≤ k ∧ k < l
```

- Portée : deux gateways sous la même CA, Orion honnête, l'adversaire termine la connexion d'Orion avec la clé TLS de g1 et ouvre une connexion vers g2 avec la clé TLS du client.
- Trace nominale : 1. ChallengeIssued(g2,s2,c2,b1,p1) ; 2. RequestSent(o1,t1;c2,G1,1000,ml_kem,r1) ; 3. AdversaryMessageInjected(quic,request,o1) ; 4. RequestReceived(s2,t1;r1) ; 5. ChallengeConsumed(s2,c2,t1) ; 6. RequestRejected(s2,target,none,wrong_gateway) ; 7. QuicConnectionClosed(s2,gateway,rejected)
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-02-E05 : Les contrôles de la requête réussissent sur une connexion et un refus tardif survient sur une autre, après consommation.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-FRA-02, TLA-02.
Contrat : §6.1 règle 7, §13 étape 4.
Adversaire : ADV-PEER. Obtient : rien. Présente : une requête à signature invalide sur une seconde connexion.

```text
∃ s,s',c,c',t,t',ck,code,why,r,j,i,r',j',i'. RequestReceived(s,t;_)@r ∧ ChallengeConsumed(s,c,t)@j ∧ RequestChecksPassed(s,t,ck)@i ∧ RequestReceived(s',t';_)@r' ∧ ChallengeConsumed(s',c',t')@j' ∧ RequestRejected(s',signature,code,why)@i' ∧ r ≤ j ∧ j < i ∧ r' ≤ j' ∧ j' < i'
```

- Portée : deux connexions.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. QuicConnectionClosed(s1,gateway,clean) ; 8. ChallengeIssued(g1,s2,c2,b1,p1) ; 9. RequestReceived(s2,t2;r2) ; 10. ChallengeConsumed(s2,c2,t2) ; 11. ClockRead(gateway,wall,1002,freshness(s2)) ; 12. RequestRejected(s2,signature,none,bad_signature) ; 13. QuicConnectionClosed(s2,gateway,rejected)
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FRA-03

#### FRA-03-P01 : Une réponse acceptée par Orion a été signée par la gateway pour cette transaction, et n'est acceptée qu'une fois.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-05, TAM-09.
Contrat : §7.2, §8.3, §13 étape 7.
Adversaire : ADV-G-TLS, ADV-C-TLS. Obtient : par relais : la réponse d'une transaction antérieure d'Orion (clé TLS de la gateway pour terminer la connexion d'Orion, clé TLS du client pour joindre la gateway) ; ou, pour un pair malveillant, un objet de sa propre transaction. Présente : cette réponse sur la connexion de la transaction courante d'Orion.

```text
∀ t,c,g,s0,s0',to,to',i,i'. ResponseVerifiedByOrion(t,accepted,to;s0,c,g)@i ⇒ (∃ md,cto,life,j. ResponseSigned(t,md,cto,life;g,c)@j ∧ j < i) ∧ (ResponseVerifiedByOrion(t,accepted,to';s0',c,g)@i' ⇒ i = i')
```

- Portée : deux gateways, plusieurs transactions dont un renouvellement et une rotation d'identité gateway et client.
- Trace nominale : ResponseSigned puis ResponseVerifiedByOrion acceptée, une fois.
- Hypothèses : HYP-02 (clé ML-DSA de la gateway non divulguée (profil ADV-G-MLDSA exclu)) ; HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E01.
- Réfutation : Orion accepte une réponse signée pour (t',c') dans la transaction (t,c), ou la même réponse deux fois.
- Mutation : Retirer transaction_id et server_challenge des octets signés de la réponse et de la comparaison. Attendu : FRA-03-P01 contredite (et FRA-03-P06).
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/authentication.rs:65`). Les octets signés couvrent transaction_id et challenge.

#### FRA-03-P02 : Une confirmation acceptée pour un pair honnête a été émise par Orion pour cette transaction, et n'est acceptée qu'une fois (pour tout pair).

Natures : Accord injectif, Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-07. Lots porteurs : TAM-05, TAM-09.
Contrat : §7.3, §8.4.
Adversaire : ADV-PEER. Obtient : sa propre confirmation d'une transaction antérieure. Présente : cette confirmation dans une autre transaction, sur sa propre connexion.

```text
∀ p,p',t,c,gen,gen',i,i'. ConfirmationAccepted(p,t,c,gen)@i ⇒ (honnete(p) ⇒ ∃ j. ConfirmationSent(t,c)@j ∧ j < i) ∧ (ConfirmationAccepted(p',t,c,gen')@i' ⇒ i = i')
```

- Portée : deux transactions concurrentes, un renouvellement avec rotation de l'identité cliente.
- Trace nominale : ConfirmationSent puis ConfirmationAccepted.
- Hypothèses : HYP-02 (clé ML-DSA du client non divulguée (profil ADV-C-MLDSA exclu)) ; HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E01, FRA-03-E02.
- Réfutation : Une confirmation d'une transaction antérieure (avant renouvellement ou rotation) est acceptée dans une autre, ou acceptée deux fois.
- Mutation : La confirmation est signée sur le seul domaine et la version, sans challenge ni transaction_id. Attendu : FRA-03-P02 contredite.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:499`). Signature vérifiée avec la clé PQ de la transaction.

#### FRA-03-P03 : La gateway n'accepte une confirmation que sur la connexion et la réservation de sa propre transaction.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-17. Lots porteurs : TAM-05, TAM-09.
Contrat : §11.2 étapes 1 et 2.
Adversaire : ADV-C-TLS-MLDSA. Obtient : une confirmation qu'il signe avec la clé ML-DSA divulguée. Présente : cette confirmation sur une autre connexion (clé TLS divulguée).

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ ∃ g,s,m,gb,prev,j,l,k. RequestAccepted(g,p,s,c,t,m;_,_,_)@j ∧ SlotReserved(p,t,gb,gen,prev,m)@l ∧ ConfirmationReceived(s,t)@k ∧ j ≤ l ∧ l < k ∧ k < i
```

- Portée : deux connexions, deux transactions dont une rollbackée ; clé ML-DSA du client divulguée admise (aucune hypothèse de signature).
- Trace nominale : RequestAccepted, SlotReserved, ConfirmationReceived sur la même connexion, ConfirmationAccepted.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E01, FRA-03-E02.
- Réfutation : Une confirmation lue sur la connexion s' est acceptée pour la réservation faite sur s, ou pour une réservation d'une génération autre que celle que l'énoncé relie (le fait que cette génération soit encore courante est ETAT-01).
- Mutation : Chercher la transaction par transaction_id sans lier la connexion ni comparer le challenge et la génération. Attendu : FRA-03-P03 contredite par une confirmation forgée avec la clé ML-DSA divulguée, sur une autre connexion.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:595`, `crates/heliosd/src/key_negotiation/protocol.rs:499`). server.rs compare transaction et challenge de la connexion ; confirm vérifie génération et propriété.

#### FRA-03-P04 : Un commit accepté par Orion a été signé par la gateway pour cette transaction, et n'est accepté qu'une fois.

Natures : Accord injectif, Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-25. Lots porteurs : TAM-05, TAM-09.
Contrat : §7.4, §8.4.
Adversaire : ADV-G-TLS, ADV-C-TLS. Obtient : par relais : le commit d'une transaction antérieure d'Orion ; ou, pour un pair malveillant, un objet de sa propre transaction. Présente : ce commit sur la connexion de la transaction courante d'Orion.

```text
∀ t,c,g,s0,s0',i,i'. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ⇒ (∃ p,gen,m,j. CommitSigned(p,t,c,gen,m;g)@j ∧ j < i) ∧ (CommitVerifiedByOrion(t,accepted;s0',c,g)@i' ⇒ i = i')
```

- Portée : un renouvellement, une rotation de l'identité gateway, commit précédent réinjecté.
- Trace nominale : CommitSigned puis CommitVerifiedByOrion acceptée.
- Hypothèses : HYP-02 (clé ML-DSA de la gateway non divulguée (profil ADV-G-MLDSA exclu)) ; HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E01, FRA-03-E02.
- Réfutation : Le commit de la transaction précédente est accepté par la transaction de renouvellement.
- Mutation : Le commit est signé sans challenge ni transaction_id et Orion ne les compare pas. Attendu : FRA-03-P04 contredite.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/client.rs:65`). Comparaison de transaction et challenge, puis signature.

#### FRA-03-P05 : Orion n'accepte un commit que reçu sur la connexion de sa propre transaction.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-25. Lots porteurs : TAM-05, TAM-09.
Contrat : §7.4, §11.4, §12.1.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : un commit qu'il signe avec la clé ML-DSA divulguée de la gateway. Présente : ce commit sur la connexion d'Orion (clé TLS divulguée de la gateway).

```text
∀ t,c,g,s0,i. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ⇒ ∃ tgt,ts,m,req,j,k. RequestSent(s0,t;c,tgt,ts,m,req)@j ∧ CommitReceivedByOrion(s0,t)@k ∧ j < k ∧ k < i
```

- Portée : deux transactions successives d'Orion ; clé ML-DSA de la gateway divulguée admise.
- Trace nominale : RequestSent, CommitReceivedByOrion sur la même connexion, CommitVerifiedByOrion.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E01.
- Réfutation : Orion déclare terminée une transaction avec un commit portant le (t,c) d'une autre.
- Mutation : Orion ne compare plus transaction_id et server_challenge du commit à ceux de sa transaction courante. Attendu : FRA-03-P05 contredite sous la clé de signature gateway divulguée.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/client.rs:40`, `crates/aether-key-negotiation/src/client.rs:65`). Le commit est lu sur le flux de la connexion de la transaction et comparé.

#### FRA-03-P06 : Orion n'accepte une réponse que pour la transaction et le challenge de la requête qu'il a envoyée sur cette connexion.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-05, TAM-09.
Contrat : §7.2, §13 étape 7.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : une réponse qu'il signe avec la clé ML-DSA divulguée de la gateway. Présente : cette réponse sur la connexion d'Orion (clé TLS divulguée de la gateway).

```text
∀ t,to,s0,c,g,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g)@i ⇒ ∃ tgt,ts,m,req,j. RequestSent(s0,t;c,tgt,ts,m,req)@j ∧ j < i
```

- Portée : deux transactions ; clé ML-DSA de la gateway divulguée admise.
- Trace nominale : RequestSent puis ResponseVerifiedByOrion acceptée sur la même connexion.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E01.
- Réfutation : Orion accepte une réponse portant le (t,c) d'une autre requête que la sienne.
- Mutation : Retirer la comparaison de transaction_id et server_challenge dans la vérification de la réponse. Attendu : FRA-03-P06 contredite sous la clé de signature gateway divulguée.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:632`). validate_for compare transaction_id puis server_challenge.

#### FRA-03-E01 : Une transaction complète, de la requête au commit vérifié.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-05, TAM-09.
Contrat : §13.
Adversaire : ADV-C-TLS, ADV-C-TLS-MLDSA, ADV-G-MLDSA, ADV-G-TLS, ADV-PEER. Obtient : rien (adversaire inactif). Présente : rien.

```text
∃ g,p,s,c,t,gb,gen,prev,md,cto,life,to,tgt,ts,req,i1,i2,i3,i4,i5,i6,i7,i8,i9,i10,i11. honnete(p) ∧ RequestSent(s,t;c,tgt,ts,m,req)@i1 ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i2 ∧ SlotReserved(p,t,gb,gen,prev,m)@i3 ∧ ResponseSigned(t,md,cto,life;g,c)@i4 ∧ ResponseVerifiedByOrion(t,accepted,to;s,c,g)@i5 ∧ ConfirmationSent(t,c)@i6 ∧ ConfirmationReceived(s,t)@i7 ∧ ConfirmationAccepted(p,t,c,gen)@i8 ∧ CommitSigned(p,t,c,gen,m;g)@i9 ∧ CommitReceivedByOrion(s,t)@i10 ∧ CommitVerifiedByOrion(t,accepted;s,c,g)@i11 ∧ i1 < i2 ∧ i2 ≤ i3 ∧ i3 < i4 ∧ i4 < i5 ∧ i5 < i6 ∧ i6 < i7 ∧ i7 < i8 ∧ i8 < i9 ∧ i9 < i10 ∧ i10 < i11
```

- Portée : une transaction honnête.
- Trace nominale : 1. ChallengeRequested(s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 4. RequestReceived(s1,t1;r1) ; 5. ChallengeConsumed(s1,c1,t1) ; 6. ClockRead(gateway,wall,1002,freshness(s1)) ; 7. RequestChecksPassed(s1,t1,ranks_1_12) ; 8. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 9. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 10. ResponseSigned(t1,ml_kem,30,86400;g1,c1) ; 11. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1) ; 12. ConfirmationSent(t1,c1) ; 13. ConfirmationReceived(s1,t1) ; 14. ConfirmationAccepted(p1,t1,c1,1) ; 15. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 16. CommitReceivedByOrion(s1,t1) ; 17. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 18. QuicConnectionClosed(s1,orion,clean)
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-03-E02 : Renouvellement avec rotation : la confirmation de la transaction précédente, injectée sur une troisième connexion, est refusée et la transaction courante aboutit.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-09. Lots porteurs : TAM-05, TAM-09.
Contrat : §12.3.
Adversaire : ADV-C-TLS, ADV-C-TLS-MLDSA, ADV-G-TLS, ADV-PEER. Obtient : la confirmation de t1, qu'il a observée par relais ou signée lui-même. Présente : cette confirmation sur une troisième connexion.

```text
∃ p,t1,t2,c1,c2,gen1,gen2,g,s1,s2,s3,gc,at,tgt,ts,m,req,code,why,a,b,d,e,f,x,h. honnete(p) ∧ ConfirmationAccepted(p,t1,c1,gen1)@a ∧ CommitVerifiedByOrion(t1,accepted;s1,c1,g)@b ∧ ClientGenerationCommitted(p,gc,at)@d ∧ RequestSent(s2,t2;c2,tgt,ts,m,req)@e ∧ AdversaryMessageInjected(quic,confirmation,s1)@f ∧ RequestRejected(s3,protocol,code,why)@x ∧ ConfirmationAccepted(p,t2,c2,gen2)@h ∧ c1 ≠ c2 ∧ s2 ≠ s3 ∧ a < b ∧ b < d ∧ d < e ∧ e < f ∧ f < x ∧ x < h
```

- Portée : deux transactions successives du même pair, la seconde sous une génération cliente suivante.
- Trace nominale : 1. ChallengeRequested(s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 4. RequestReceived(s1,t1;r1) ; 5. ChallengeConsumed(s1,c1,t1) ; 6. ClockRead(gateway,wall,1002,freshness(s1)) ; 7. RequestChecksPassed(s1,t1,ranks_1_12) ; 8. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 9. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 10. ResponseSigned(t1,ml_kem,30,86400;g1,c1) ; 11. ResponseVerifiedByOrion(t1,accepted,30;s1,c1,g1) ; 12. ConfirmationSent(t1,c1) ; 13. ConfirmationReceived(s1,t1) ; 14. ConfirmationAccepted(p1,t1,c1,1) ; 15. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 16. CommitReceivedByOrion(s1,t1) ; 17. CommitVerifiedByOrion(t1,accepted;s1,c1,g1) ; 18. QuicConnectionClosed(s1,orion,clean) ; 19. ClientGenerationCommitted(p1,1,40) ; 20. ChallengeRequested(s2) ; 21. ChallengeIssued(g1,s2,c2,b1,p1) ; 22. RequestSent(s2,t2;c2,G1,1100,ml_kem,r2) ; 23. RequestReceived(s2,t2;r2) ; 24. ChallengeConsumed(s2,c2,t2) ; 25. ClockRead(gateway,wall,1102,freshness(s2)) ; 26. RequestChecksPassed(s2,t2,ranks_1_12) ; 27. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1100,r2) ; 28. SlotReserved(p1,t2,1,2,active,ml_kem) ; 29. ResponseSigned(t2,ml_kem,30,86400;g1,c2) ; 30. ResponseVerifiedByOrion(t2,accepted,30;s2,c2,g1) ; 31. AdversaryMessageInjected(quic,confirmation,s1) ; 32. RequestRejected(s3,protocol,none,confirmation_before_request) ; 33. ConfirmationSent(t2,c2) ; 34. ConfirmationReceived(s2,t2) ; 35. ConfirmationAccepted(p1,t2,c2,2) ; 36. CommitSigned(p1,t2,c2,2,ml_kem;g1) ; 37. CommitReceivedByOrion(s2,t2) ; 38. CommitVerifiedByOrion(t2,accepted;s2,c2,g1) ; 39. QuicConnectionClosed(s2,orion,clean)
- Hypothèses : HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-03-P07 : Par le tunnel, seul un slot ml_kem committé est réservé, par une demande ml_kem.

Natures : Authentification. Modes : ml_kem. Menaces : MEN-09, MEN-17. Lots porteurs : TAM-05, TAM-09.
Contrat : §13 étape 4 rang 12, §7.6.
Adversaire : ADV-PEER. Obtient : un canal de tunnel depuis sa propre VIP. Présente : une demande de renouvellement sur un slot non renouvelable, ou en static_psk.

```text
∀ s,v,p,q,md,o,g,c,t,m,gb,ga,prev,i,j,k. TunnelConnectionClassified(s,v,p,q,md,o)@i ∧ RequestAccepted(g,p,s,c,t,m;_,_,_)@j ∧ SlotReserved(p,t,gb,ga,prev,m)@k ⇒ prev = committed_ml_kem ∧ m = ml_kem
```

- Portée : connexions de tunnel, tout état de slot à la réservation et tout mode demandé ; attribution par défaut à FRA-03, l'obligation propre étant VIE-01.
- Trace nominale : Connexion de tunnel classée, demande ml_kem acceptée, réservation sur un slot ml_kem committé.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E03.
- Réfutation : Une réservation faite par le tunnel sur un slot qui n'est pas committé en ml_kem, ou pour une demande static_psk.
- Mutation : La gateway réserve sans contrôler l'état du slot ni le mode d'une connexion de tunnel. Attendu : FRA-03-P07 contredite ; FRA-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### FRA-03-P08 : Un engagement static_psk refusé l'est après la réservation et ne laisse rien de durable.

Natures : Authentification. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-17. Lots porteurs : TAM-05, TAM-09.
Contrat : §13 étape 4 rang 15, §9.1.
Adversaire : ADV-PEER. Obtient : aucun PSK configuré ou un PSK faux. Présente : une requête static_psk dont l'engagement ne correspond pas.

```text
∀ s,t,p,req,code,why,gb,ga,prev,m,r,i,j. RequestReceived(s,t;req)@r ∧ SlotReserved(p,t,gb,ga,prev,m)@i ∧ RequestRejected(s,static_commitment,code,why)@j ⇒ m = static_psk ∧ r < i ∧ i < j ∧ gb ≠ ga ∧ (∄ md,cd,k. CandidateDerivedAtGateway(t,md,cd)@k) ∧ (∄ ci,gn,l. InstallCallIssued(p,t,ci,gn)@l) ∧ (∄ f,w,o,n. FloorSyncCallReturned(p,f,w,o)@n ∧ i < n ∧ n < j ∧ ¬(∃ t2,c2,g2,k. ConfirmationAccepted(p,t2,c2,g2)@k ∧ t2 ≠ t ∧ i < k ∧ k < n)) ∧ (∃ z. RestoreCallIssued(p,t,previous)@z ∧ i < z) ∧ (∃ h. TransactionIdRecorded(t,p)@h) ∧ ((∃ gr,x. SlotRestoredLogically(p,t,prev,ga,gr)@x ∧ gr ≠ ga ∧ i < x) ∨ (∃ cs,y. RestoreFailed(p,t,cs)@y ∧ i < y))
```

- Portée : une transaction pour le pair ; restauration réussie, ou échouée deux fois (si la réécriture échoue encore à la sortie de la connexion, le slot reste preparing, fermé par défaut) ; les autres effets durables et le repos ne sont pas des événements énoncés ici ; énoncé sans retrait ni révocation concurrents du pair (le §11.3 et le code n'écrivent alors rien).
- Trace nominale : Réservation, identifiant au cache, refus, restauration du slot avec une seconde génération.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E04.
- Réfutation : Un refus à cet étage sans réservation préalable, ou suivi d'un candidat posé, d'un plancher relevé, d'un identifiant absent du cache ou d'un slot non rendu sans échec de restauration.
- Mutation : La gateway rend le refus sans abandonner la transaction réservée. Attendu : FRA-03-P08 contredite ; FRA-03-E04 reste atteinte.
- Rust : non_examinée. À établir.

#### FRA-03-P09 : Une clé d'encapsulation refusée au contrôle FIPS 203 l'est après la réservation et ne laisse rien de durable.

Natures : Authentification. Modes : ml_kem. Menaces : MEN-09, MEN-17. Lots porteurs : TAM-05, TAM-09.
Contrat : §13 étape 4 rang 14, §11.3.
Adversaire : ADV-PEER. Obtient : une clé ML-KEM de bonne longueur qui échoue au contrôle du module. Présente : sa requête signée portant cette clé.

```text
∀ s,t,p,req,code,why,gb,ga,prev,m,r,i,j. RequestReceived(s,t;req)@r ∧ SlotReserved(p,t,gb,ga,prev,m)@i ∧ RequestRejected(s,kem_input,code,why)@j ⇒ m = ml_kem ∧ r < i ∧ i < j ∧ gb ≠ ga ∧ (∄ md,cd,k. CandidateDerivedAtGateway(t,md,cd)@k) ∧ (∄ ci,gn,l. InstallCallIssued(p,t,ci,gn)@l) ∧ (∄ f,w,o,n. FloorSyncCallReturned(p,f,w,o)@n ∧ i < n ∧ n < j ∧ ¬(∃ t2,c2,g2,k. ConfirmationAccepted(p,t2,c2,g2)@k ∧ t2 ≠ t ∧ i < k ∧ k < n)) ∧ (∃ z. RestoreCallIssued(p,t,previous)@z ∧ i < z) ∧ (∃ h. TransactionIdRecorded(t,p)@h) ∧ ((∃ gr,x. SlotRestoredLogically(p,t,prev,ga,gr)@x ∧ gr ≠ ga ∧ i < x) ∨ (∃ cs,y. RestoreFailed(p,t,cs)@y ∧ i < y))
```

- Portée : une transaction pour le pair ; restauration réussie, ou échouée deux fois (si la réécriture échoue encore à la sortie de la connexion, le slot reste preparing, fermé par défaut) ; les autres effets durables et le repos ne sont pas des événements énoncés ici ; énoncé sans retrait ni révocation concurrents du pair (le §11.3 et le code n'écrivent alors rien).
- Trace nominale : Réservation, identifiant au cache, refus, restauration du slot avec une seconde génération.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-03-E05.
- Réfutation : Un refus à cet étage sans réservation préalable, ou suivi d'un candidat posé, d'un plancher relevé, d'un identifiant absent du cache ou d'un slot non rendu sans échec de restauration.
- Mutation : La gateway rend le refus sans abandonner la transaction réservée. Attendu : FRA-03-P09 contredite ; FRA-03-E05 reste atteinte.
- Rust : non_examinée. À établir.

#### FRA-03-E03 : Un renouvellement par le tunnel réserve un slot ml_kem committé ; un autre est refusé sur un slot statique.

Natures : Atteignabilité. Modes : ml_kem. Menaces : MEN-09. Lots porteurs : TAM-05, TAM-09.
Contrat : §13 étape 4 rang 12, §7.6.
Adversaire : ADV-PEER. Obtient : un canal de tunnel depuis sa propre VIP. Présente : une demande sur un slot statique.

```text
∃ s,s2,v,v2,p,g,c,t,gb,ga,q,md,o,code,why,i,j,k,l,n. TunnelConnectionClassified(s,v,p,committed_ml_kem,ml_kem,accepted)@i ∧ RequestAccepted(g,p,s,c,t,ml_kem;_,_,_)@j ∧ SlotReserved(p,t,gb,ga,committed_ml_kem,ml_kem)@k ∧ TunnelConnectionClassified(s2,v2,p,q,md,o)@l ∧ RequestRejected(s2,renewal,code,why)@n ∧ i < j ∧ j ≤ k ∧ k < l ∧ l < n
```

- Portée : deux connexions de tunnel.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. TunnelConnectionClassified(s1,vip1,p1,committed_ml_kem,ml_kem,accepted) ; 5. ClockRead(gateway,wall,1002,freshness(s1)) ; 6. RequestChecksPassed(s1,t1,ranks_1_12) ; 7. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 8. SlotReserved(p1,t1,4,5,committed_ml_kem,ml_kem) ; 9. QuicConnectionClosed(s1,gateway,clean) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. RequestReceived(s2,t2;r2) ; 12. ChallengeConsumed(s2,c2,t2) ; 13. TunnelConnectionClassified(s2,vip1,p1,configured_static,ml_kem,refused) ; 14. RequestRejected(s2,renewal,none,not_renewable) ; 15. QuicConnectionClosed(s2,gateway,rejected)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-03-E04 : Refus à l'étage static_commitment après la réservation, puis restauration du slot.

Natures : Atteignabilité. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TAM-05, TAM-09.
Contrat : §13 étape 4 rang 15, §9.1.
Adversaire : ADV-PEER. Obtient : aucun PSK configuré ou un PSK faux. Présente : une requête static_psk dont l'engagement ne correspond pas.

```text
∃ s,t,p,req,code,why,gb,ga,prev,gr,r,i,h,j,x. RequestReceived(s,t;req)@r ∧ SlotReserved(p,t,gb,ga,prev,static_psk)@i ∧ TransactionIdRecorded(t,p)@h ∧ RequestRejected(s,static_commitment,code,why)@j ∧ SlotRestoredLogically(p,t,prev,ga,gr)@x ∧ r < i ∧ i < j ∧ i < x
```

- Portée : une transaction.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,static_psk;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,static_psk) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. RequestRejected(s1,static_commitment,none,commitment_mismatch) ; 12. QuicConnectionClosed(s1,gateway,rejected)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-03-E05 : Refus à l'étage kem_input après la réservation, puis restauration du slot.

Natures : Atteignabilité. Modes : ml_kem. Menaces : MEN-09. Lots porteurs : TAM-05, TAM-09.
Contrat : §13 étape 4 rang 14, §11.3.
Adversaire : ADV-PEER. Obtient : une clé ML-KEM de bonne longueur qui échoue au contrôle du module. Présente : sa requête signée portant cette clé.

```text
∃ s,t,p,req,code,why,gb,ga,prev,gr,r,i,h,j,x. RequestReceived(s,t;req)@r ∧ SlotReserved(p,t,gb,ga,prev,ml_kem)@i ∧ TransactionIdRecorded(t,p)@h ∧ RequestRejected(s,kem_input,code,why)@j ∧ SlotRestoredLogically(p,t,prev,ga,gr)@x ∧ r < i ∧ i < j ∧ i < x
```

- Portée : une transaction.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. RequestRejected(s1,kem_input,none,bad_kem_key) ; 12. QuicConnectionClosed(s1,gateway,rejected)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FRA-04

#### FRA-04-P01 : Une requête acceptée porte un horodatage à 30 secondes au plus de l'horloge de la gateway.

Natures : Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-19, MEN-09. Lots porteurs : TIM-01, TIM-09.
Contrat : §4.5, §7.1, §17.2.
Adversaire : ADV-PEER, ADV-FAULT. Obtient : un horodatage choisi par lui dans sa propre requête ; sauts d'horloge ordinaires (CAP-TIME-04). Présente : la requête sur sa propre connexion.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ ts = ts_of(req) ∧ ∃ now,k. ClockRead(gateway,wall,now,freshness(s))@k ∧ k < i ∧ |now - ts| ≤ 30
```

- Portée : horloge murale de la gateway lue au contrôle de fraîcheur de la connexion s (point freshness(s)) ; sauts d'horloge admis entre les lectures ; toute acceptation lit l'horloge avant d'être acceptée ; l'horodatage ts de l'acceptation est celui de la requête signée, ts_of(req).
- Trace nominale : ClockRead au contrôle, écart ≤ 30, RequestAccepted.
- Hypothèses : HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Atteignabilité : FRA-04-E01.
- Réfutation : Une requête dont l'horodatage s'écarte de plus de 30 s (passé ou futur) est acceptée, ou une acceptation dont l'horodatage contrôlé n'est pas celui de la requête signée.
- Mutation : Contrôle unilatéral (now - ts ≤ 30) qui admet un horodatage futur. Attendu : FRA-04-P01 contredite.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:539`). assert_fresh, abs_diff symétrique.

#### FRA-04-P02 : Le contrôle de fraîcheur est total et exact sur tout u64, et un succès des contrôles l'implique à l'instant de la lecture de l'horloge.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-19. Lots porteurs : RUST-02.
Contrat : §7.1, §13 étape 4 rang 6, §17.2.
Adversaire : ADV-PEER. Obtient : un horodatage quelconque dans sa propre requête. Présente : la requête sur sa propre connexion.

```text
(∀ ts,now ∈ u64. fresh(ts,now) se calcule sans débordement et fresh(ts,now) ⇔ ts ≠ 0 ∧ max(ts,now) - min(ts,now) ≤ 30) ∧ (∀ s,t,r,i,k,ck,now,req. RequestReceived(s,t;req)@r ∧ ClockRead(gateway,wall,now,freshness(s))@k ∧ RequestChecksPassed(s,t,ck)@i ∧ r < k ∧ k < i ⇒ fresh(ts_of(req), now))
```

- Portée : tout couple (ts, now) de u64, dont 0, 1, u64::MAX, now ± 30 et now ± 31 ; le contrôle d'horodatage seul.
- Trace nominale : ts = now : fresh vaut vrai ; ts = now + 31 : fresh vaut faux ; une requête qui a passé les contrôles a un horodatage dans la fenêtre.
- Atteignabilité : FRA-04-E01.
- Réfutation : Un couple (ts, now) provoque une panique ou un résultat différent de la formule.
- Mutation : Soustraction signée ou non vérifiée (now - ts) au lieu d'abs_diff. Attendu : FRA-04-P02 contredite par ts = u64::MAX.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:539`, `crates/aether/src/key_negotiation/messages.rs:478`). abs_diff ; ts = 0 refusé par validate.

#### FRA-04-P03 : Une requête hors fenêtre à l'instant de la lecture de l'horloge est refusée à l'étage freshness, avant toute cryptographie.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23, MEN-10. Lots porteurs : RUST-02.
Contrat : §13 étape 4 rang 6, §17.2.
Adversaire : ADV-PEER. Obtient : une requête hors fenêtre à signature invalide. Présente : la requête sur sa propre connexion.

```text
∀ s,t,r,k,now,req. RequestReceived(s,t;req)@r ∧ ClockRead(gateway,wall,now,freshness(s))@k ∧ r < k ∧ ¬fresh(ts_of(req), now) ⇒ ∃ code,why,j. RequestRejected(s,freshness,code,why)@j ∧ k < j
```

- Portée : requête dont l'horodatage est hors fenêtre ou nul ; la lecture de l'horloge du point freshness(s) existe seulement si les rangs 1 à 5 ont réussi ; signature, certificat ou engagement invalides admis.
- Trace nominale : Requête hors fenêtre à signature fausse : RequestRejected au stade horodatage.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-04-E03.
- Réfutation : Une requête hors fenêtre à l'instant de la lecture passe l'étage freshness, ou le refus ne vient qu'après un contrôle cryptographique.
- Mutation : Permuter le contrôle d'horodatage et la vérification de signature. Attendu : FRA-04-P03 contredite.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:273`). verify_against appelle assert_fresh avant le certificat et la signature.

#### FRA-04-P04 : Une requête acceptée d'un pair honnête a été signée par Orion sur le challenge émis par cette connexion, après son émission.

Natures : Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TIM-01, TAM-05.
Contrat : §6, §17.2.
Adversaire : ADV-G-TLS, ADV-C-TLS. Obtient : par relais (clé TLS de la gateway pour terminer la connexion d'Orion, clé TLS du client pour joindre la gateway) : la requête qu'Orion signe sur un challenge relayé, retenue et jamais livrée à sa connexion d'origine. Présente : la requête retenue sur une connexion ultérieure, encore dans la fenêtre de ±30 s.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ b,s0,j,k. ChallengeIssued(g,s,chal(req),b,p)@j ∧ RequestSent(s0,t;chal(req),tgt,ts,m,req)@k ∧ j < k ∧ k < i
```

- Portée : pair p honnête ; au moins deux requêtes signées dans la même fenêtre de ±30 s ; le contrôle d'horodatage peut réussir pour toutes ; cache absent ; une requête peut être retenue sans jamais être livrée ; s0 est la connexion d'Orion (relais admis).
- Trace nominale : ChallengeIssued, RequestSent, RequestAccepted.
- Hypothèses : HYP-02 (clé ML-DSA du client non divulguée (profil ADV-C-MLDSA exclu)) ; HYP-04 (deux tirages honnêtes distincts (challenge, transaction_id), entre connexions, gateways et démarrages ; ne dit pas que chaque émission tire une valeur neuve) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Atteignabilité : FRA-04-E02.
- Réfutation : Une requête signée par Orion sur un challenge déjà consommé, émis ailleurs, ou avant l'émission du challenge de s, est acceptée alors que son horodatage est dans la fenêtre.
- Mutation : Retirer le challenge des octets signés de la requête (ou de la comparaison). Attendu : FRA-04-P04 contredite alors que FRA-04-P01 reste établie.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/authentication.rs:36`, `crates/aether-key-negotiation/src/server.rs:480`). Le challenge entre dans les octets signés de la requête et est comparé à celui de la connexion.

#### FRA-04-E01 : Une requête dans la fenêtre est acceptée, une requête hors fenêtre est refusée à l'étage freshness.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-19. Lots porteurs : TIM-01, TIM-09, RUST-02.
Contrat : §20.1.
Adversaire : ADV-FAULT, ADV-PEER. Obtient : rien. Présente : une requête à horodatage hors fenêtre sur une seconde connexion.

```text
∃ g,p,s,s',c,c',t,t',tgt,ts,req,req',now,now',ck,code,why,a,b,d,e,o,r,r'. RequestReceived(s,t;req)@r ∧ ClockRead(gateway,wall,now,freshness(s))@a ∧ RequestChecksPassed(s,t,ck)@b ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@d ∧ RequestReceived(s',t';req')@r' ∧ ClockRead(gateway,wall,now',freshness(s'))@e ∧ RequestRejected(s',freshness,code,why)@o ∧ |now - ts| ≤ 30 ∧ |now' - ts_of(req')| > 30 ∧ r < a ∧ a < b ∧ b < d ∧ d < r' ∧ r' < e ∧ e < o
```

- Portée : deux connexions.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. QuicConnectionClosed(s1,gateway,clean) ; 8. ChallengeIssued(g1,s2,c2,b1,p1) ; 9. RequestReceived(s2,t2;r2) ; 10. ChallengeConsumed(s2,c2,t2) ; 11. ClockRead(gateway,wall,1102,freshness(s2)) ; 12. RequestRejected(s2,freshness,none,out_of_window) ; 13. QuicConnectionClosed(s2,gateway,rejected)
- Hypothèses : HYP-15 (horloge monotone de la gateway pour les durées ; horloge murale de la gateway pour la dérive de ±30 s).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-04-E02 : Relais : la requête retenue est présentée sur une seconde connexion et refusée ; une nouvelle requête honnête est acceptée sur une troisième.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09. Lots porteurs : TIM-01, TAM-05.
Contrat : Obligation FRA-04.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : par relais : la requête retenue d'Orion. Présente : la requête retenue sur la connexion s', puis la nouvelle requête honnête sur s''.

```text
∃ g,p,s,s',s'',s0,s0'',c,c',c'',b,t,t'',tgt,ts,ts'',req,req'',code,why,a,d,e,f,r,l,x,h,o. honnete(p) ∧ ChallengeIssued(g,s,c,b,p)@a ∧ RequestSent(s0,t;c,tgt,ts,m,req)@d ∧ ChallengeIssued(g,s',c',b,p)@e ∧ AdversaryMessageInjected(quic,request,s0)@f ∧ RequestReceived(s',t;req)@r ∧ RequestRejected(s',challenge,code,why)@l ∧ ChallengeIssued(g,s'',c'',b,p)@x ∧ RequestSent(s0'',t'';c'',tgt,ts'',m,req'')@h ∧ RequestAccepted(g,p,s'',c'',t'',m;tgt,ts'',req'')@o ∧ |ts'' - ts| ≤ 30 ∧ s ≠ s' ∧ s' ≠ s'' ∧ a < d ∧ d < e ∧ e < f ∧ f < r ∧ r < l ∧ l < x ∧ x < h ∧ h < o
```

- Portée : deux connexions, deux requêtes à moins de 30 s l'une de l'autre.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 3. ChallengeIssued(g1,s2,c2,b1,p1) ; 4. AdversaryMessageInjected(quic,request,o1) ; 5. RequestReceived(s2,t1;r1) ; 6. RequestRejected(s2,challenge,none,other_challenge) ; 7. QuicConnectionClosed(s2,gateway,rejected) ; 8. ChallengeIssued(g1,s3,c3,b1,p1) ; 9. RequestSent(o3,t3;c3,G1,1010,ml_kem,r3) ; 10. RequestReceived(s3,t3;r3) ; 11. ChallengeConsumed(s3,c3,t3) ; 12. ClockRead(gateway,wall,1012,freshness(s3)) ; 13. RequestChecksPassed(s3,t3,ranks_1_12) ; 14. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1010,r3) ; 15. QuicConnectionClosed(s3,orion,clean) ; 16. QuicConnectionClosed(s1,network,idle)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FRA-04-E03 : Une requête hors fenêtre atteint la gateway et est refusée à l'étage freshness.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-02.
Contrat : §17.2.
Adversaire : ADV-PEER. Obtient : une requête à signature invalide, hors fenêtre. Présente : cette requête sur sa propre connexion.

```text
∃ s,t,req,now,code,why,r,k,j. RequestReceived(s,t;req)@r ∧ ClockRead(gateway,wall,now,freshness(s))@k ∧ RequestRejected(s,freshness,code,why)@j ∧ |now - ts_of(req)| > 30 ∧ r < k ∧ k < j
```

- Portée : une connexion.
- Trace nominale : 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1102,freshness(s1)) ; 5. RequestRejected(s1,freshness,none,out_of_window) ; 6. QuicConnectionClosed(s1,gateway,rejected)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils du noyau cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.
<!-- END:proprietes -->

## Cas de rejeu

<!-- BEGIN:rejeux -->
| Cas | Message | D'où | Vers où | Phase | Cache | Redémarrage | Divulgation | Profils | Obtient | Présente | Exclu par | Événement attendu | Menaces | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RPL-01 | request | connexion s (acceptée) | même connexion s | après consommation, avant confirmation | intact | non | aucune | ADV-PEER | sa propre requête acceptée sur s | une seconde copie sur s | FRA-02-P01, FRA-02-P02 | RequestRejected | MEN-09 | La trame tombe dans l'attente de confirmation : refus et rollback conditionnel. |
| RPL-02 | request | deux copies concurrentes | même connexion s | avant consommation | intact | non | aucune | ADV-PEER | sa propre requête | deux copies concurrentes sur s | FRA-02-P01, FRA-02-P06, FRA-02-P02 | RequestRejected | MEN-09 |  |
| RPL-03 | request | connexion s | autre connexion s' de la même gateway | après acceptation | intact | non | aucune | ADV-PEER | sa propre requête signée sur le challenge de s | sur s' de sa propre clé TLS | FRA-02-P08, FRA-02-P07, FRA-04-P04 | RequestRejected | MEN-09 |  |
| RPL-04 | request | connexion s | autre connexion s' de la même gateway | après acceptation | évincé ou vide | non | aucune | ADV-PEER, ADV-FAULT | sa propre requête | sur s', cache évincé ou vidé à un instant libre | FRA-02-P08, FRA-02-P07, FRA-04-P04 | RequestRejected | MEN-09 |  |
| RPL-05 | request | gateway g1 | gateway g2 de la même CA | après acceptation | vide chez g2 | non | aucune | ADV-PEER, ADV-GW-ALT | sa propre requête désignant g1 | sur la connexion de g2 (même CA, même pair admis) | FRA-02-P04, FRA-02-P08, FRA-02-P07 | RequestRejected | MEN-08 |  |
| RPL-06 | request | démarrage b | démarrage b' de la même gateway | après redémarrage | vide | oui | aucune | ADV-PEER, ADV-FAULT | sa propre requête enregistrée avant le redémarrage | après redémarrage (instant libre, CT-27) | FRA-02-P05, FRA-02-P08, FRA-02-P07 | RequestRejected | MEN-09 | FRA-02-P05 n'exclut que la variante où l'état du challenge survivrait au redémarrage ; la requête enregistrée porte l'ancien challenge, exclue par FRA-02-P08. |
| RPL-07 | request | connexion s (requête retenue, jamais livrée) | connexion s' ultérieure | dans la fenêtre de ±30 s | vide pour ce transaction_id | non | clé TLS de la gateway et clé TLS du client | ADV-G-TLS, ADV-C-TLS | la requête qu'Orion signe sur un challenge relayé, retenue et jamais livrée à sa connexion d'origine | sur une connexion ultérieure s', dans la fenêtre de ±30 s | FRA-02-P08, FRA-04-P04 | RequestRejected | MEN-09 |  |
| RPL-08 | request | connexion d'Orion terminée par un relais, challenge de g2 présenté comme celui de g1 | gateway g2 | temps réel | intact | non | clé TLS de g1 et clé TLS du client | ADV-G-TLS, ADV-C-TLS | la requête signée par Orion sur un challenge de g2, désignant g1 | sur la connexion de g2 | FRA-02-P04 | RequestRejected | MEN-08 | Trace de relais de FRA-02-P04 : celle qui nuit à un client honnête ; le pair malveillant (RPL-05) et la rotation sont les autres traces qui contredisent P04 sous la mutation. |
| RPL-09 | request | connexion d'Orion terminée par un relais | autre connexion de la gateway désignée | temps réel, requête jamais acceptée auparavant | intact | non | clé TLS de la gateway et clé TLS du client | ADV-G-TLS, ADV-C-TLS | la requête signée par Orion sur un challenge relayé de la gateway désignée | sur la connexion de cette gateway qui a émis le challenge | **non exclu** : Ce n'est pas un rejeu : la requête signée n'est acceptée qu'une fois, avec le challenge de la connexion d'arrivée. Le protocole ne lie pas la requête au canal TLS d'Orion. (PROP-IDE) | RequestAccepted | MEN-08 |  |
| RPL-10 | request | connexion s | même connexion s | après expiration du challenge | intact | non | aucune | ADV-PEER | sa propre requête | la requête après 45 s sur s ; refus au rang 1 (étage challenge, §5.3 : challenge expiré) | FRA-01-P04, FRA-01-P05 | RequestRejected | MEN-09 |  |
| RPL-11 | request | connexion s après un refus | même connexion s | après RequestRejected | intact | non | aucune | ADV-PEER | sa propre requête | sur s après un refus | FRA-01-P06 | RequestRejected | MEN-09 |  |
| RPL-12 | request | connexion s fermée | même connexion s (trame en vol) | après fermeture | intact | non | aucune | ADV-NET | aucun objet : il coupe la connexion (CAP-NET-01) | la trame en vol à la fermeture | FRA-01-P07 | QuicConnectionClosed | MEN-09 |  |
| RPL-13 | response | transaction antérieure (t',c') | transaction courante d'Orion | attente de la réponse | sans objet | non | clé TLS de la gateway et clé TLS du client | ADV-G-TLS, ADV-C-TLS | par relais : la réponse d'une transaction antérieure d'Orion (il termine la connexion d'Orion avec la clé TLS de la gateway et joint la gateway avec la clé TLS du client) ; ou, pour un pair malveillant, un objet de sa propre transaction | cette réponse sur la connexion de la transaction courante | FRA-03-P01, FRA-03-P06 | ResponseVerifiedByOrion | MEN-09 | Issue refusée. |
| RPL-14 | confirmation | transaction antérieure du même pair (avant renouvellement ou rotation) | transaction preparing courante | attente de la confirmation | sans objet | non | aucune | ADV-PEER | sa propre confirmation antérieure | dans la transaction preparing courante, sur sa connexion | FRA-03-P02, FRA-03-P03 | RollbackTriggered | MEN-09, MEN-07 |  |
| RPL-15 | confirmation | transaction concurrente d'un autre pair ou connexion | transaction preparing | attente de la confirmation | sans objet | non | clé ML-DSA du client | ADV-C-TLS-MLDSA | une confirmation qu'il forge | sur une autre connexion de ce client | FRA-03-P03 | RollbackTriggered | MEN-09 |  |
| RPL-16 | commit | transaction précédente | transaction de renouvellement d'Orion | attente du commit | sans objet | non | clé TLS de la gateway et clé TLS du client | ADV-G-TLS, ADV-C-TLS | par relais : le commit d'une transaction antérieure d'Orion ; ou, pour un pair malveillant, un objet de sa propre transaction | ce commit sur la connexion de la transaction de renouvellement | FRA-03-P04, FRA-03-P05 | CommitVerifiedByOrion | MEN-09, MEN-25 | Issue refusée. |
| RPL-17 | réponse, confirmation ou commit | démarrage b | démarrage b' | après redémarrage | sans objet | oui | clé TLS de la gateway et clé TLS du client | ADV-G-TLS, ADV-C-TLS, ADV-FAULT | par relais : une réponse d'un démarrage antérieur de la gateway | sur la connexion d'Orion après redémarrage (instant libre) | FRA-03-P01, FRA-03-P04 | ResponseVerifiedByOrion | MEN-09 | Réponse reçue par Orion : issue refusée. Aucune transaction preparing ne survit au redémarrage de la gateway ; la confirmation après redémarrage est RPL-22. |
| RPL-18 | confirmation présentée comme commit, ou inversement | même transaction | même transaction | réflexion | sans objet | non | aucune | ADV-PEER | sa propre confirmation ou commit | comme l'autre objet, sur la même transaction | **non exclu** : Les deux objets ont la même forme et ne diffèrent que par le domaine : séparation des domaines. (PROP-IDE) | AdversaryMessageInjected | MEN-10 |  |
| RPL-19 | release | tunnel antérieur | tunnel courant | après commit | sans objet | non | aucune | ADV-NET | paquets du tunnel capturés (CAP-NET-02) : l'injection de données authentifiées dans le tunnel n'est pas accordée tant que WireGuard tient (HYP-08) | le release capturé dans un tunnel ultérieur | **non exclu** : Le release ne consomme aucun challenge et n'a pas d'horodatage ; son propriétaire est installed_transaction_id (VIE-04). (PROP-VIE) | ReleaseNoOp | MEN-20 |  |
| RPL-20 | request | gateway avant instantané | gateway restaurée depuis un instantané (DRBG dupliqué) | après restauration | vide | oui | aucune | ADV-FAULT | une restauration d'instantané de la gateway (hors noyau : ligne MEN-26 du catalogue) | la requête après restauration | **non exclu** : Si le DRBG rejoue son état, le même challenge peut être réémis : hypothèse HC-10. (PROP-CLE) | ChallengeIssued | MEN-26, MEN-12 |  |
| RPL-21 | request | connexion s (transaction en cours) | autre connexion s' (copie refusée) | pendant preparing | intact | non | aucune | ADV-PEER | sa propre requête (copie refusée) | sur s' pendant que la transaction de s est preparing | FRA-02-P08, FRA-02-P07 | RequestRejected | MEN-09 | L'absence d'effet du refus sur la transaction en cours (D-09) relève d'ETAT-05 (PROP-ETAT). |
| RPL-22 | confirmation | transaction preparing d'un démarrage antérieur | gateway après redémarrage | après redémarrage | sans objet | oui | aucune | ADV-PEER, ADV-FAULT | sa propre confirmation antérieure | sur une connexion du nouveau démarrage | FRA-03-P02, FRA-03-P03 | RequestRejected | MEN-09 | Aucune transaction preparing ne survit au redémarrage (§11.1) : la confirmation ne trouve pas sa réservation et reçoit rejected. |
| RPL-23 | request | valeur de challenge d'une autre connexion, d'un autre démarrage ou devinée | connexion s | première requête | intact | non | aucune | ADV-PEER | une valeur de 32 octets quelconque | dans une requête signée par lui sur s ; refus au rang 1 (étage challenge) | FRA-02-P03, FRA-02-P08 | RequestRejected | MEN-09 | Cas du test a_wrong_challenge_is_refused_then_the_connection_is_closed (challenge inconnu écrit directement sur le flux). |
<!-- END:rejeux -->

## Traces par profil d'adversaire

<!-- BEGIN:profils -->
| Trace | Profils | Propriétés visées | Résumé | Événements |
| --- | --- | --- | --- | --- |
| PT-NET-01 | ADV-NET | FRA-01-P01, FRA-01-P07 | Livraison perdue : la requête d'Orion ne parvient pas, la connexion est perdue ; chaque émission porte un challenge distinct, sur deux gateways ; la seconde requête parvient, son challenge est consommé, puis le réseau perd la connexion (antécédent de FRA-01-P07 atteint). | 1. ChallengeRequested(o1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 4. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 5. QuicConnectionClosed(s1,network,lost) ; 6. ChallengeRequested(o2) ; 7. ChallengeIssued(g1,s2,c2,b1,p1) ; 8. ChallengeIssued(g2,s3,c3,b9,p1) ; 9. RequestSent(o2,t2;c2,G1,1000,ml_kem,r2) ; 10. RequestReceived(s2,t2;r2) ; 11. ChallengeConsumed(s2,c2,t2) ; 12. QuicConnectionClosed(s2,network,lost) |
| PT-PEER-01 | ADV-PEER | FRA-01-P02, FRA-01-P06, FRA-02-P01, FRA-02-P02, FRA-02-P03, FRA-02-P06, FRA-02-P07, FRA-02-P08, FRA-02-P09 | Pair malveillant : sa requête est acceptée, une seconde requête sur la même connexion est refusée, la même requête présentée sur une autre connexion est refusée au rang 1. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. RequestReceived(s1,t2;r2) ; 8. RequestRejected(s1,confirmation,none,unexpected_frame) ; 9. QuicConnectionClosed(s1,gateway,rejected) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. AdversaryMessageInjected(quic,request,s1) ; 12. RequestReceived(s2,t1;r1) ; 13. RequestRejected(s2,challenge,none,other_challenge) ; 14. QuicConnectionClosed(s2,gateway,rejected) |
| PT-PEER-02 | ADV-PEER | FRA-01-P03, FRA-01-P06 | Pair malveillant : seconde demande de challenge refusée (protocol), requête injectée ensuite. | 1. AdversaryMessageInjected(quic,challenge_request,s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. AdversaryMessageInjected(quic,challenge_request,s1) ; 4. RequestRejected(s1,protocol,none,second_challenge_request) ; 5. QuicConnectionClosed(s1,gateway,rejected) ; 6. AdversaryMessageInjected(quic,request,s1) |
| PT-PEER-03 | ADV-PEER | FRA-01-P04, FRA-01-P05 | Pair malveillant : requête après 45 s refusée au rang 1 ; requête consommée à 44 s de l'émission acceptée. | 1. ChallengeIssued(g1,s1,c1,b1,p1) tau=0 ; 2. TimerExpired(challenge_validity,gateway,s1) tau=45 ; 3. RequestReceived(s1,t1;r1) tau=50 ; 4. RequestRejected(s1,challenge,none,expired) tau=50 ; 5. QuicConnectionClosed(s1,gateway,rejected) tau=50 ; 6. ChallengeIssued(g1,s2,c2,b1,p1) tau=5 ; 7. RequestReceived(s2,t2;r2) tau=49 ; 8. ChallengeConsumed(s2,c2,t2) tau=49 ; 9. ClockRead(gateway,wall,1002,freshness(s2)) tau=49 ; 10. RequestChecksPassed(s2,t2,ranks_1_12) tau=49 ; 11. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) tau=49 ; 12. TimerExpired(challenge_validity,gateway,s2) tau=50 |
| PT-PEER-04 | ADV-PEER | FRA-01-P08, FRA-03-P02 | Pair malveillant : négociation complète sous 90 s avec ses propres clés, aucun événement d'Orion. | 1. NegotiationPermitAcquired(s1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestReceived(s1,t1;r1) ; 4. ChallengeConsumed(s1,c1,t1) ; 5. ClockRead(gateway,wall,1002,freshness(s1)) ; 6. RequestChecksPassed(s1,t1,ranks_1_12) ; 7. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 8. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 9. ResponseSigned(t1,ml_kem,30,86400;g1,c1) ; 10. ConfirmationReceived(s1,t1) ; 11. ConfirmationAccepted(p1,t1,c1,1) ; 12. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 13. QuicConnectionClosed(s1,gateway,clean) |
| PT-PEER-05 | ADV-PEER | FRA-04-P02, FRA-04-P03 | Pair malveillant : requête à 30 s de la lecture acceptée, requête à 31 s refusée à l'étage freshness. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1030,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. QuicConnectionClosed(s1,gateway,clean) ; 8. ChallengeIssued(g1,s2,c2,b1,p1) ; 9. RequestReceived(s2,t2;r2) ; 10. ChallengeConsumed(s2,c2,t2) ; 11. ClockRead(gateway,wall,1031,freshness(s2)) ; 12. RequestRejected(s2,freshness,none,out_of_window) ; 13. QuicConnectionClosed(s2,gateway,rejected) |
| PT-PEER-06 | ADV-PEER | FRA-02-P04 | Pair malveillant : requête signée sur le challenge de g2 et désignant g1 ; g2 refuse à l'étage target ; puis g2 accepte du même pair une requête qui la désigne (antécédent de FRA-02-P04 atteint). | 1. ChallengeIssued(g2,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. RequestRejected(s1,target,none,wrong_gateway) ; 5. QuicConnectionClosed(s1,gateway,rejected) ; 6. ChallengeIssued(g2,s2,c2,b1,p1) ; 7. RequestReceived(s2,t2;r2) ; 8. ChallengeConsumed(s2,c2,t2) ; 9. ClockRead(gateway,wall,1002,freshness(s2)) ; 10. RequestChecksPassed(s2,t2,ranks_1_12) ; 11. RequestAccepted(g2,p1,s2,c2,t2,ml_kem;G2,1000,r2) |
| PT-GWALT-01 | ADV-GW-ALT | FRA-02-P03 | Gateway alternative : un challenge émis par g2 présenté à g1 est refusé au rang 1 ; puis g1 accepte une requête sur son propre challenge (antécédent de FRA-02-P03 atteint). | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. ChallengeIssued(g2,s9,c2,b2,p1) ; 3. RequestReceived(s1,t1;r1) ; 4. RequestRejected(s1,challenge,none,other_challenge) ; 5. QuicConnectionClosed(s1,gateway,rejected) ; 6. ChallengeIssued(g1,s3,c3,b1,p1) ; 7. RequestReceived(s3,t2;r2) ; 8. ChallengeConsumed(s3,c3,t2) ; 9. ClockRead(gateway,wall,1002,freshness(s3)) ; 10. RequestChecksPassed(s3,t2,ranks_1_12) ; 11. RequestAccepted(g1,p1,s3,c3,t2,ml_kem;G1,1000,r2) |
| PT-FAULT-01 | ADV-FAULT, ADV-PEER | FRA-02-P05, FRA-02-P07, FRA-04-P01 | Redémarrage à instant libre : la requête enregistrée avant le redémarrage est refusée après ; la lecture d'horloge précède l'acceptation ; puis une requête sur un challenge émis après le redémarrage est acceptée (antécédent de FRA-02-P05 atteint). | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. QuicConnectionClosed(s1,gateway,clean) ; 8. ProcessStarted(g1,b2) ; 9. ChallengeIssued(g1,s2,c2,b2,p1) ; 10. AdversaryMessageInjected(quic,request,s1) ; 11. RequestReceived(s2,t1;r1) ; 12. RequestRejected(s2,challenge,none,other_challenge) ; 13. QuicConnectionClosed(s2,gateway,rejected) ; 14. ChallengeIssued(g1,s3,c3,b2,p1) ; 15. RequestReceived(s3,t2;r2) ; 16. ChallengeConsumed(s3,c3,t2) ; 17. ClockRead(gateway,wall,1002,freshness(s3)) ; 18. RequestChecksPassed(s3,t2,ranks_1_12) ; 19. RequestAccepted(g1,p1,s3,c3,t2,ml_kem;G1,1000,r2) |
| PT-RELAY-01 | ADV-G-TLS, ADV-C-TLS | FRA-04-P04 | Relais : la requête retenue d'Orion est refusée sur une seconde connexion, la nouvelle requête honnête est acceptée. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 3. ChallengeIssued(g1,s2,c2,b1,p1) ; 4. AdversaryMessageInjected(quic,request,o1) ; 5. RequestReceived(s2,t1;r1) ; 6. RequestRejected(s2,challenge,none,other_challenge) ; 7. QuicConnectionClosed(s2,gateway,rejected) ; 8. ChallengeIssued(g1,s3,c3,b1,p1) ; 9. RequestSent(o3,t3;c3,G1,1010,ml_kem,r3) ; 10. RequestReceived(s3,t3;r3) ; 11. ChallengeConsumed(s3,c3,t3) ; 12. ClockRead(gateway,wall,1012,freshness(s3)) ; 13. RequestChecksPassed(s3,t3,ranks_1_12) ; 14. RequestAccepted(g1,p1,s3,c3,t3,ml_kem;G1,1010,r3) ; 15. QuicConnectionClosed(s3,orion,clean) ; 16. QuicConnectionClosed(s1,network,idle) |
| PT-RELAY-02 | ADV-PEER, ADV-G-TLS, ADV-C-TLS | FRA-02-P04 | Relais : Orion vise g1, g2 refuse la requête qui désigne g1 ; puis g1 accepte la requête d'Orion qui la désigne (antécédent de FRA-02-P04 atteint). | 1. ChallengeIssued(g2,s2,c2,b1,p1) ; 2. RequestSent(o1,t1;c2,G1,1000,ml_kem,r1) ; 3. AdversaryMessageInjected(quic,request,o1) ; 4. RequestReceived(s2,t1;r1) ; 5. ChallengeConsumed(s2,c2,t1) ; 6. RequestRejected(s2,target,none,wrong_gateway) ; 7. QuicConnectionClosed(s2,gateway,rejected) ; 8. ChallengeIssued(g1,s1,c1,b1,p1) ; 9. RequestSent(o1,t2;c1,G1,1000,ml_kem,r2) ; 10. RequestReceived(s1,t2;r2) ; 11. ChallengeConsumed(s1,c1,t2) ; 12. ClockRead(gateway,wall,1002,freshness(s1)) ; 13. RequestChecksPassed(s1,t2,ranks_1_12) ; 14. RequestAccepted(g1,p1,s1,c1,t2,ml_kem;G1,1000,r2) |
| PT-RELAY-03 | ADV-G-TLS, ADV-C-TLS | FRA-03-P01, FRA-03-P04 | Relais : la réponse et le commit d'une transaction précédente, présentés à Orion dans la transaction suivante, sont refusés. | 1. ChallengeRequested(o1) ; 2. ChallengeIssued(g1,s1,c1,b1,p1) ; 3. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 4. RequestReceived(s1,t1;r1) ; 5. ChallengeConsumed(s1,c1,t1) ; 6. ClockRead(gateway,wall,1002,freshness(s1)) ; 7. RequestChecksPassed(s1,t1,ranks_1_12) ; 8. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 9. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 10. ResponseSigned(t1,ml_kem,30,86400;g1,c1) ; 11. ResponseVerifiedByOrion(t1,accepted,30;o1,c1,g1) ; 12. ConfirmationSent(t1,c1) ; 13. ConfirmationReceived(s1,t1) ; 14. ConfirmationAccepted(p1,t1,c1,1) ; 15. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 16. CommitReceivedByOrion(o1,t1) ; 17. CommitVerifiedByOrion(t1,accepted;o1,c1,g1) ; 18. QuicConnectionClosed(s1,orion,clean) ; 19. ChallengeRequested(o2) ; 20. ChallengeIssued(g1,s2,c2,b1,p1) ; 21. RequestSent(o2,t2;c2,G1,1100,ml_kem,r2) ; 22. AdversaryMessageInjected(quic,response,o1) ; 23. ResponseVerifiedByOrion(t1,rejected,0;o2,c1,g1) ; 24. AdversaryMessageInjected(quic,commit,o1) ; 25. CommitVerifiedByOrion(t1,rejected;o2,c1,g1) ; 26. QuicConnectionClosed(s2,network,lost) |
| PT-FORGE-01 | ADV-G-TLS, ADV-G-MLDSA | FRA-03-P05, FRA-03-P06 | Gateway usurpée avec sa clé ML-DSA : réponse et commit signés par l'adversaire sur la requête réelle d'Orion ; chacun s'appuie sur un RequestSent. | 1. ChallengeRequested(o1) ; 2. RequestSent(o1,t1;c1,G1,1000,ml_kem,r1) ; 3. ResponseVerifiedByOrion(t1,accepted,30;o1,c1,g1) ; 4. ConfirmationSent(t1,c1) ; 5. CommitReceivedByOrion(o1,t1) ; 6. CommitVerifiedByOrion(t1,accepted;o1,c1,g1) |
| PT-CTLSMLDSA-01 | ADV-C-TLS-MLDSA | FRA-03-P03 | Clés TLS et ML-DSA du client : l'adversaire signe requête et confirmation sur s1 ; la confirmation présentée sur s2 n'est pas acceptée. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 8. ResponseSigned(t1,ml_kem,30,86400;g1,c1) ; 9. ConfirmationReceived(s1,t1) ; 10. ConfirmationAccepted(p1,t1,c1,1) ; 11. CommitSigned(p1,t1,c1,1,ml_kem;g1) ; 12. ChallengeIssued(g1,s2,c2,b1,p1) ; 13. AdversaryMessageInjected(quic,confirmation,s1) ; 14. ConfirmationReceived(s2,t1) ; 15. RequestRejected(s2,protocol,none,confirmation_before_request) ; 16. QuicConnectionClosed(s2,gateway,rejected) |
| PT-PEER-07 | ADV-PEER | FRA-03-P07 | Pair malveillant : renouvellement permis, puis demande par le tunnel sur un slot statique, refusée au rang 12. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. TunnelConnectionClassified(s1,vip1,p1,committed_ml_kem,ml_kem,accepted) ; 5. ClockRead(gateway,wall,1002,freshness(s1)) ; 6. RequestChecksPassed(s1,t1,ranks_1_12) ; 7. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 8. SlotReserved(p1,t1,4,5,committed_ml_kem,ml_kem) ; 9. QuicConnectionClosed(s1,gateway,clean) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) ; 11. RequestReceived(s2,t2;r2) ; 12. ChallengeConsumed(s2,c2,t2) ; 13. TunnelConnectionClassified(s2,vip1,p1,configured_static,ml_kem,refused) ; 14. RequestRejected(s2,renewal,none,not_renewable) ; 15. QuicConnectionClosed(s2,gateway,rejected) |
| PT-PEER-08 | ADV-PEER | FRA-03-P08 | Pair malveillant : engagement static_psk faux, refusé au rang 15 après la réservation. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,static_psk;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,static_psk) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. RequestRejected(s1,static_commitment,none,commitment_mismatch) ; 12. QuicConnectionClosed(s1,gateway,rejected) |
| PT-PEER-09 | ADV-PEER | FRA-03-P09 | Pair malveillant : clé d'encapsulation invalide, refusée au rang 14 après la réservation. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. RequestRejected(s1,kem_input,none,bad_kem_key) ; 12. QuicConnectionClosed(s1,gateway,rejected) |
| PT-PEER-10 | ADV-PEER | FRA-03-P08 | Pair malveillant : après l'abandon, une seconde transaction du même pair synchronise le plancher et commite ; l'énoncé reste vrai. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,static_psk;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,static_psk) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. RequestRejected(s1,static_commitment,none,commitment_mismatch) ; 12. QuicConnectionClosed(s1,gateway,rejected) ; 13. ChallengeIssued(g1,s2,c2,b1,p1) ; 14. RequestReceived(s2,t2;r2) ; 15. ChallengeConsumed(s2,c2,t2) ; 16. ClockRead(gateway,wall,1002,freshness(s2)) ; 17. RequestChecksPassed(s2,t2,ranks_1_12) ; 18. RequestAccepted(g1,p1,s2,c2,t2,static_psk;G1,1000,r2) ; 19. SlotReserved(p1,t2,2,3,idle,static_psk) ; 20. TransactionIdRecorded(t2,p1) ; 21. CandidateDerivedAtGateway(t2,static_psk,cand2) ; 22. InstallCallIssued(p1,t2,cand2,3) ; 23. ResponseSigned(t2,static_psk,30,86400;g1,c2) ; 24. ConfirmationReceived(s2,t2) ; 25. ConfirmationAccepted(p1,t2,c2,3) ; 26. FloorSyncCallReturned(p1,static_psk,w1,success) ; 27. CommitSigned(p1,t2,c2,3,static_psk;g1) ; 28. QuicConnectionClosed(s2,gateway,clean) |
| PT-PEER-11 | ADV-PEER | FRA-03-P09 | Pair malveillant : après l'abandon, une seconde transaction du même pair synchronise le plancher et commite ; l'énoncé reste vrai. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. RequestRejected(s1,kem_input,none,bad_kem_key) ; 12. QuicConnectionClosed(s1,gateway,rejected) ; 13. ChallengeIssued(g1,s2,c2,b1,p1) ; 14. RequestReceived(s2,t2;r2) ; 15. ChallengeConsumed(s2,c2,t2) ; 16. ClockRead(gateway,wall,1002,freshness(s2)) ; 17. RequestChecksPassed(s2,t2,ranks_1_12) ; 18. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) ; 19. SlotReserved(p1,t2,2,3,idle,ml_kem) ; 20. TransactionIdRecorded(t2,p1) ; 21. CandidateDerivedAtGateway(t2,ml_kem,cand2) ; 22. InstallCallIssued(p1,t2,cand2,3) ; 23. ResponseSigned(t2,ml_kem,30,86400;g1,c2) ; 24. ConfirmationReceived(s2,t2) ; 25. ConfirmationAccepted(p1,t2,c2,3) ; 26. FloorSyncCallReturned(p1,ml_kem,w1,success) ; 27. CommitSigned(p1,t2,c2,3,ml_kem;g1) ; 28. QuicConnectionClosed(s2,gateway,clean) |
| PT-PEER-12 | ADV-PEER | FRA-03-P08 | Pair malveillant : après l'abandon et avant l'émission du refus, une autre transaction du même pair est réservée et synchronise le plancher ; l'énoncé reste vrai. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,static_psk;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,static_psk) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. ChallengeIssued(g1,s2,c2,b1,p1) ; 12. RequestReceived(s2,t2;r2) ; 13. ChallengeConsumed(s2,c2,t2) ; 14. ClockRead(gateway,wall,1002,freshness(s2)) ; 15. RequestChecksPassed(s2,t2,ranks_1_12) ; 16. RequestAccepted(g1,p1,s2,c2,t2,static_psk;G1,1000,r2) ; 17. SlotReserved(p1,t2,2,3,idle,static_psk) ; 18. TransactionIdRecorded(t2,p1) ; 19. CandidateDerivedAtGateway(t2,static_psk,cand2) ; 20. InstallCallIssued(p1,t2,cand2,3) ; 21. ResponseSigned(t2,static_psk,30,86400;g1,c2) ; 22. ConfirmationReceived(s2,t2) ; 23. ConfirmationAccepted(p1,t2,c2,3) ; 24. FloorSyncCallReturned(p1,static_psk,w1,success) ; 25. RequestRejected(s1,static_commitment,none,commitment_mismatch) ; 26. QuicConnectionClosed(s1,gateway,rejected) ; 27. CommitSigned(p1,t2,c2,3,static_psk;g1) ; 28. QuicConnectionClosed(s2,gateway,clean) |
| PT-PEER-13 | ADV-PEER | FRA-03-P09 | Pair malveillant : après l'abandon et avant l'émission du refus, une autre transaction du même pair est réservée et synchronise le plancher ; l'énoncé reste vrai. | 1. ChallengeIssued(g1,s1,c1,b1,p1) ; 2. RequestReceived(s1,t1;r1) ; 3. ChallengeConsumed(s1,c1,t1) ; 4. ClockRead(gateway,wall,1002,freshness(s1)) ; 5. RequestChecksPassed(s1,t1,ranks_1_12) ; 6. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 7. SlotReserved(p1,t1,0,1,idle,ml_kem) ; 8. TransactionIdRecorded(t1,p1) ; 9. RestoreCallIssued(p1,t1,previous) ; 10. SlotRestoredLogically(p1,t1,idle,1,2) ; 11. ChallengeIssued(g1,s2,c2,b1,p1) ; 12. RequestReceived(s2,t2;r2) ; 13. ChallengeConsumed(s2,c2,t2) ; 14. ClockRead(gateway,wall,1002,freshness(s2)) ; 15. RequestChecksPassed(s2,t2,ranks_1_12) ; 16. RequestAccepted(g1,p1,s2,c2,t2,ml_kem;G1,1000,r2) ; 17. SlotReserved(p1,t2,2,3,idle,ml_kem) ; 18. TransactionIdRecorded(t2,p1) ; 19. CandidateDerivedAtGateway(t2,ml_kem,cand2) ; 20. InstallCallIssued(p1,t2,cand2,3) ; 21. ResponseSigned(t2,ml_kem,30,86400;g1,c2) ; 22. ConfirmationReceived(s2,t2) ; 23. ConfirmationAccepted(p1,t2,c2,3) ; 24. FloorSyncCallReturned(p1,ml_kem,w1,success) ; 25. RequestRejected(s1,kem_input,none,bad_kem_key) ; 26. QuicConnectionClosed(s1,gateway,rejected) ; 27. CommitSigned(p1,t2,c2,3,ml_kem;g1) ; 28. QuicConnectionClosed(s2,gateway,clean) |
<!-- END:profils -->

## Révisions (SG-7, à approuver par le relecteur)

<!-- BEGIN:revisions -->
| Révision | Changement | Motif |
| --- | --- | --- |
| R-01 | FRA-02-P01 à P06 suivent la numérotation de MODEL-SEMANTICS.md (l. 79-85) et non le seul exemple du schéma ; P07 à P09 et E02 à E05 sont ajoutés. | Le rejeu d'une même requête signée, l'indépendance du cache, la liaison du challenge de la requête à la connexion et la consommation avant tout contrôle n'étaient portés par aucun énoncé. |
| R-02 | Arguments de modèle ajoutés ou retirés (table event_additions du registre, contrôlée contre events.yaml). Ajoutés : gateway g en tête de ChallengeIssued ; après « ; », cible tgt, horodatage ts et terme signé req dans RequestAccepted ; challenge, tgt, ts, req dans RequestSent ; gateway et challenge dans ResponseSigned ; connexion, challenge et gateway dans ResponseVerifiedByOrion et CommitVerifiedByOrion ; gateway dans CommitSigned. Retirés : expires_in_secs de ChallengeIssued ; client_nonce et candidate_id_model de RequestSent. Le c des faits gateway (ChallengeIssued, ChallengeConsumed, RequestAccepted) est le challenge de la connexion (challenge_id), chal(req) est le challenge que porte la requête signée ; dans ResponseVerifiedByOrion, ConfirmationAccepted et CommitVerifiedByOrion, (t,c) sont ceux que porte l'objet signé reçu, non ceux que le vérificateur attendait. Ronde 2 : RequestReceived gagne l'argument req (terme reçu, après le point-virgule) ; le point de ClockRead s'écrit freshness(s) (la lecture de l'horloge au contrôle de fraîcheur de la connexion s). | events.yaml ne distingue pas le challenge de la connexion de celui de la requête, ni la gateway visée de la gateway servante ; sans ces arguments les liaisons de FRA-02 et FRA-03 ne sont pas énonçables (I-1 de la revue). Proposition SG-3 à SPEC-EVENTS. |
| R-03 | Observable de FRA-02-P04 : la gateway désignée tgt par la requête acceptée, comparée à l'identité servie ident(g). Condition de compromission : aucune capacité spécifique n'est requise pour contredire P04 sous la mutation (le pair malveillant ADV-PEER ou la rotation suffisent) ; le relais ADV-G-TLS cumulé à ADV-C-TLS est la trace qui nuit à un client honnête, portée par FRA-02-E04. Aucun profil du noyau n'est ajouté ni retiré. | Le catalogue dit « sur une autre gateway » sans observable ; l'hypothèse « seul le relais contredit P04 » de la première version était fausse (revue I-3). |
| R-04 | La « connexion » de « inutilisable sur une autre connexion » est celle du challenge côté gateway, pas le canal TLS d'Orion (RPL-09 non exclu). | Le challenge n'est pas signé par la gateway et la requête n'est pas liée au canal TLS. |
| R-05 | FRA-04 « anti-rejeu dépend du challenge » est énoncé comme « signée après l'émission du challenge consommé » (P04), sur le challenge que porte la requête, et non comme une métapropriété sur le modèle sans horodatage. | Forme falsifiable sur une trace. |
| R-06 | FRA-01-P04 borne l'expiration à la consommation, pas à l'acceptation. | Texte du §13 après B61 : le challenge est consommé au rang 1 ; AMB-92 L1 et L2 ne se distinguent plus sur le challenge. |
| R-07 | Autres changements d'observable, listés pour approbation : (a) RequestChecksPassed n'est employé que comme garde de consommation (FRA-02-P09) et dans le sens « succès ⇒ horodatage dans la fenêtre à l'instant de la lecture » (FRA-04-P02), jamais en équivalence ; (b) le troisième argument d'AdversaryMessageInjected est l'origine ; la destination est donnée par RequestReceived ; (c) les valeurs de stage de RequestRejected forment une liste fermée, conventions.stages, tirée du §13 étape 4 (rangs 1 à 12) et des refus hors étape 4 ; un challenge expiré est refusé à l'étage challenge ; (d) fonctions de modèle : ident, chal, ts_of, fresh, τ, wall, freshness ; (e) FRA-04-P02 est de forme fonction (nature Fonctions) ; (f) honnete(p) (conventions.honnete) restreint les énoncés qui exigent un événement d'Orion ; (g) le c des faits gateway est le challenge de la connexion, chal(req) celui de la requête signée. | Relevés de la revue (I-4, I-6) et des conventions de notation ; aucun n'est une condition de compromission ni une population. |
| R-08 | Ronde 2 : événements d'Orion émis seulement pour un pair honnête (honnete(p)) ; FRA-02-P07 et FRA-02-E02 sans RequestSent ; FRA-04-P04 et FRA-03-P02 restreintes à honnete(p) ; FRA-02-P09 porte sur la première requête reçue ; FRA-01-E06 ajoutée ; chaque -Enn porte une trace ordonnée (formal.trace), évaluée contre toutes les propriétés ; chaque couple (propriété, profil) a une trace de profil (profile_traces). | Contradictions entre énoncés relevées par la re-relecture (C-1, N-1, N-2, N-3) : un modèle fidèle à events.yaml doit satisfaire toutes les propriétés sur toute trace atteignable. |
| R-09 | Vague finale de B15 (mineurs M-1 à M-5 de la re-relecture 2) : énoncé renforcé, FRA-04-P01 lie l'horodatage de l'acceptation à ts_of(req) ; la citation de l'étage confirmation devient « la lecture de la confirmation échoue ou la connexion se ferme » et FRA-01-E06 cite le §11.3 ; les traces PT-NET-01, PT-GWALT-01, PT-PEER-06, PT-RELAY-02 et PT-FAULT-01 sont prolongées pour atteindre l'antécédent de leur cible ; quatre limites ajoutées et la limite de l'évaluateur complétée (conjoint arithmétique de FRA-04-P02). | M-5 : l'ancien énoncé restait vrai pour une gateway qui contrôlerait un autre horodatage que celui de la requête signée. M-3 : l'ancienne citation décrivait un autre refus. M-4 : sept couples (propriété, profil) n'avaient qu'une trace où l'antécédent n'était pas atteint. M-1, M-2 : limites dites dans le rapport seulement. |
| R-10 | Réalignement sur le §13 étape 4 récrit par D-86 (quinze contrôles) : citations des étages challenge et forms et de FRA-02-E05, rangs et ordre de conventions.stages, rangs cités par FRA-02-P09 et FRA-04-P02 et P03 ; FRA-02-E04, PT-PEER-06 et PT-RELAY-02 ne lisent plus l'horloge avant un refus à l'étage target, qui précède désormais la fraîcheur. | Correction de contrat D-86 ; aucun énoncé formel n'est modifié. |
| R-11 | 2026-12-24 : réserve CT-52 sur FRA-04-P03 levée ; lecture de CT-52 et AMB-45 retenue. | Le §13 étape 4 place la fraîcheur au rang 6, avant les contrôles FIPS 204 (rangs 8 et 9) et FIPS 203 (rang 14). |
| R-12 | 2026-12-24 : étages renewal, kem_input et static_commitment ; fiches FRA-03-P07 à P09 et FRA-03-E03 à E05 ; traces PT-PEER-07 à 09 ; littéral ranks_1_11 remplacé par ranks_1_12 (tout ce qui précède la réservation). | Arbitrage de Fable sur les points laissés ouverts par R-10. |
| R-13 | 2026-12-24, relecture : FRA-03-P08 et P09 bornent le plancher à la fenêtre de la réservation au refus et exigent la demande de restauration ; traces PT-PEER-10 et 11 ; ordre des traces de restauration et de classement de tunnel corrigé ; adversaire de FRA-02-P09 aligné sur les rangs 2 à 15. | P08 et P09 étaient fausses après un commit ultérieur du même pair et vraies sans restauration. |
| R-14 | 2026-12-24, relecture : FRA-03-P08 et P09 n'interdisent plus le plancher d'une autre transaction du même pair réservée après l'abandon (traces PT-PEER-12 et 13) et excluent le retrait et la révocation concurrents ; citations de FRA-01-P07, E02 et E04 recalées sur le §6.1 règle 4 (D-90). | Réserves du relecteur et fusion de main 2695fb53. |
| R-15 | 2026-12-24, relecture : FRA-03-P08 et P09 n'excusent un plancher que par la confirmation acceptée d'une autre transaction du pair (§11.2), et non par sa seule réservation ; marge de latence du challenge maintenue à TIM-01. | La clause de R-14 excusait le plancher synchronisé par la transaction abandonnée. |
| R-16 | 2026-12-24, fusion de main 6a45cdee : limite sur la seconde demande de restauration mise à jour, le §11.3 ne hésitant plus ; énoncés inchangés. | D-102. |

| Événement | Arguments ajoutés | Arguments retirés |
| --- | --- | --- |
| ChallengeIssued | gateway | expires_in_secs |
| RequestSent | challenge, target, timestamp, req | client_nonce, candidate_id_model |
| RequestAccepted | target, timestamp, req |  |
| ResponseSigned | gateway, challenge |  |
| ResponseVerifiedByOrion | connection, challenge, gateway |  |
| CommitSigned | gateway |  |
| CommitVerifiedByOrion | connection, challenge, gateway |  |
| RequestReceived | req |  |
<!-- END:revisions -->

## Ambiguïtés et lectures retenues

<!-- BEGIN:ambiguites -->
| Ambiguïté | Lecture retenue |
| --- | --- |
| AMB-36 | Résolue par le texte de B61 (§6.1 règle 5) : consommation à la lecture de la première requête, avant tout contrôle. |
| AMB-92 | Consommation au rang 1 (texte courant, B61) : la fenêtre du rang 3 au rang 12 n'existe plus et les lectures L1 et L2 coïncident sur le challenge. Origine des 45 s : l'émission par la gateway, seule mesurable par la gateway. Cette lecture n'est pas la plus défavorable au protocole (R-G2) : mesurer depuis la réception par Orion allonge la fenêtre du délai réseau. Elle est retenue pour FRA-01-P05 et déclarée (lecture dépassée le 2026-12-24 par D-90, voir limits) ; la marge de latence est à instruire par TIM-01. La question de l'origine, fixée par D-90, ne reste plus à TIM-01. |
| AMB-37 | Portée de l'élimination du rejeu : connexion, gateway, démarrage, sans le cache (FRA-02-P07). |
| AMB-21 | Horloge murale de la gateway contre timestamp_unix d'Orion ; la dérive entre les deux est libre, la borne porte sur la lecture de la gateway. |
| CT-52 | Lecture retenue le 2026-12-24 (arbitrage de Fable après D-86) : le décodage ne vérifie que longueurs et formes ; les contrôles FIPS 204 précèdent la vérification de signature (rangs 8 et 9) et le contrôle FIPS 203 est fait à l'encapsulation (rang 14), après la réservation. Aucune réserve sur FRA-04-P03. |
| AMB-91 | Sans effet sur ces énoncés : la concurrence entre transactions d'un même pair relève d'ETAT-01. |
| AMB-45 | Même question que CT-52, même lecture retenue le 2026-12-24. |
| AMB-38 | Aucun énoncé ne dépend du code public d'un refus. |
| AMB-18 | Seules les bornes de 45 s et 90 s sont énoncées ; leur somme avec les autres délais n'est pas dite. |
| AMB-81 | FRA-03 ne porte que la liaison à la transaction (t,c) ; gateway et identités relèvent d'AUT-01 et AUT-02. |
<!-- END:ambiguites -->

## Limites et écarts relevés

<!-- BEGIN:limites -->
- Seconde demande de restauration : depuis D-102, les §11.3 et §13 étape 4 disent que la sortie de la connexion la redemande une fois, sauf si la connexion est détruite quand le processus n'a plus de runtime (arrêt) ; FRA-03-P08 et P09 ne l'exigent pas encore, leur énoncé restant à relire.
- FRA-03-P08 et P09 n'ordonnent pas la demande de restauration et le refus : le contrat ne le fixe pas ; les traces suivent le code (abandon avant le refus).
- Énoncés seulement : aucun modèle exécuté, aucun verdict ; la falsifiabilité des mutations personnalisées n'est pas vérifiée par exécution.
- Écart clos par D-86 : le §13 étape 4 ordonne désormais clé WireGuard (rang 3), cible (4), plancher (5), horodatage (6), ordre suivi par server.rs puis protocol.rs et messages.rs.
- Rangs 12, 14 et 15 (D-86) portés par FRA-03-P07 à P09, rattachés par défaut à FRA-03 : l'obligation propre du rang 12 est VIE-01, celle de l'abandon des rangs 14 et 15 est ETAT-05. La comparaison en temps constant et l'absence de repos ne sont pas énoncées.
- Rust : ancres lues à f9555c87 pour les fiches « examinée » seulement ; aucun test exécuté.
- La fraîcheur au sens d'imprévisibilité et la qualité de l'aléa ne sont pas énoncées ici (CLE-04, CLE-06).
- MUT-02 de mutation-lot.yaml attend FRA-02-P03 contredite ; retirer la comparaison de la gateway désignée contredit FRA-02-P04 (trois traces : pair malveillant, rotation, relais), pas P03. Mutation-lot.yaml n'est pas modifié ici (réserve transmise).
- Corrections relues sur le texte courant : D-10 (FRA-02-P01, P06, P09 ; R-06), D-11 et D-29 (FRA-01-P06), D-18 (consommation locale à la connexion, hors sérialiseur : FRA-02-P01), D-08 (FRA-03-P03), D-09 (RPL-21) ; D-12 et D-56 ne touchent pas FRA (PROP-IDE, ETAT-03) ; D-07 et D-13 sont retirées.
- Le test a_challenge_cannot_be_replayed_on_another_connection (tests/transport.rs:223) n'est cité par aucune fiche : negotiate refuse localement le challenge différent (client.rs:258-262) et la requête rejouée n'atteint pas la gateway. Le test a_wrong_challenge_is_refused_then_the_connection_is_closed (connection_lifecycle.rs:348) écrit une requête à challenge inconnu sur le flux et ne montre que : rejected, puis fermeture.
- Les trames partielles et les demandes répétées n'ont pas d'événement dans events.yaml : FRA-01-E05 ne les énonce pas.
- events.yaml (définition de RequestChecksPassed, LIN-01, state.yaml) porte encore l'ancien ordre (consommation au rang 12), périmé depuis B61 : à signaler à l'hôte. La définition de RequestChecksPassed est reprise le 2026-12-24 (EV-R01) ; LIN-01 reste à reprendre.
- RPL-09 (relais en temps réel vers la gateway désignée) n'est exclu par aucune propriété de FRA : limite déclarée de FRA-02, transmise à PROP-IDE (AUT-01, AUT-02) comme énoncé à porter ou limite à son tour.
- Les énoncés sont analysés et évalués par un évaluateur fini intégré à check_props.py (X-23 à X-25) sur des traces ordonnées de quelques dizaines d'événements : il détecte une contradiction entre un énoncé et une trace, il ne prouve rien sur l'ensemble des traces du modèle. Le premier conjoint de FRA-04-P02 (∀ ts,now ∈ u64 : fresh se calcule sans débordement et vaut ts ≠ 0 ∧ écart ≤ 30) est hors de l'évaluateur : check_props.py le retire avant l'analyse (eval_text) et n'évalue que le second conjoint ; la matrice « aucune case fausse » ne couvre donc pas la partie arithmétique, qui relève de RUST-02.
- Le code répond protocol à une requête mal formée (rang 2 du contrat : étage forms), après consommation du challenge (server.rs:509-520) : écart contrat et code transmis à FIX-02, non corrigé ici.
- La lecture d'horloge est nommée freshness(s) : une seule lecture par connexion au contrôle de fraîcheur ; events.yaml nomme le point sans connexion.
- La rotation de feuille PQ (trace 2 de la réfutation de FRA-02-P04) n'a pas de -Enn : cette réfutation reste conditionnelle (« avec la rotation modélisée ») et la trace 2 ne compte pas pour la sensibilité de MUT-02.
- honnete(p) sous ADV-PEER : le pair contrôlé n'émet aucun événement d'Orion et les énoncés restreints à honnete(p) ne disent rien de lui ; le choix du pair contrôlé est un fait de trace libre (trace_facts.honest). Un autre pair p' reste honnête et couvert, les énoncés étant quantifiés sur p.
- FRA-01-P07, FRA-02-P03 (sous ADV-GW-ALT), FRA-02-P04 et FRA-02-P05 : sous leurs profils, le modèle non muté refuse l'attaque, et la faute visée (consommation après fermeture, acceptation d'un challenge d'une autre gateway ou d'avant le redémarrage, tgt ≠ ident(g)) n'est atteinte que dans le modèle muté. Leurs traces de profil atteignent l'antécédent par un échange légitime ajouté après le refus (X-25 l'exige désormais) : elles montrent que l'énoncé n'est pas vrai à vide, non qu'il résiste à l'attaque.
- Les règles X-17 à X-25 de check_props.py sont obligatoires pour tout registre PROP-* depuis la vague finale de B15 : un registre sans event_additions emploie les paramètres d'events.yaml tels quels, et `conventions` est requis.
- 2026-12-24, D-90 (§4.5, §6.1 règle 4) : le contrat fait désormais courir les 45 s depuis l'acceptation du flux, qui précède l'émission ; expires_in_secs n'est qu'une borne haute. FRA-01-P05 reste vraie (borne depuis l'émission, plus faible que celle du contrat) mais n'énonce pas la borne depuis l'acceptation, faute d'événement pour cet instant ; la lecture de AMB-92 est dépassée ; la question de l'origine transmise à TIM-01 est dépassée, pas celle de la marge : la marge de latence reste à instruire, le client dispose de moins de 45 s.
- FRA-03-P08 et P09 : seule une confirmation acceptée d'une autre transaction du pair entre la réservation abandonnée et le plancher l'excuse.
<!-- END:limites -->

## Réserves transmises

<!-- BEGIN:reserves -->
| Destinataire | Réserve transmise |
| --- | --- |
| PROP-VIE | VIE-01 : FRA-03-P07 énonce le contrôle du rang 12 faute de registre VIE ; à reprendre ou confirmer. |
| PROP-ETAT | ETAT-05 : FRA-03-P08 et P09 énoncent l'abandon après les rangs 14 et 15 ; à reprendre ou confirmer, avec l'absence de repos. |
| PROP-IDE | AUT-01 : la gateway désignée (tgt) par la requête acceptée est celle qu'Orion a choisie ; FRA-02-P04 ne porte que la comparaison locale. |
| PROP-IDE | AUT-01, AUT-02 : liaison au canal ou relais en temps réel (RPL-09). |
| PROP-IDE | FIL-02 : séparation des domaines entre confirmation et commit (RPL-18). |
| PROP-IDE | AUT-02 : un commit signé implique une confirmation acceptée de la même transaction. |
| PROP-ETAT | ETAT-05 : effet d'un rejeu refusé sur la transaction en cours (RPL-21, D-09) ; ETAT-06 : pas de rollback après signature. |
| PROP-VIE | VIE-04 : rejeu du release (RPL-19). |
| PROP-CLE | CLE-04, CLE-06 : aléa du challenge, HC-10 (RPL-20). |
| PROP-OBS | OBS-03 : permis et budgets ; OBS-01 : codes des refus. |
| PROP-SCHEMA | mutation-lot.yaml MUT-02, expected_negative : lire « FRA-02-P04 (liaison à la gateway visée) contredite ; FRA-02-P03 reste établie » ; trois traces (pair malveillant, rotation, relais ADV-G-TLS + ADV-C-TLS), la seule qui nuit à un client honnête étant le relais. Fichier hors du périmètre de ce lot. |
| FIX-01 | Test à écrire : un rejeu du challenge d'une autre connexion qui atteint la gateway (écrire la trame avec write_frame, comme connection_lifecycle.rs:348), car a_challenge_cannot_be_replayed_on_another_connection est refusé côté client avant l'envoi (client.rs:258-262). Fiche à ouvrir par la session hôte. |
| FIX-02 | Écart à fiche : server.rs:509-520 répond protocol à une requête mal formée après consommation du challenge, alors que le §13 dit « tout échec produit un unique rejected » et que le §5.3 réserve protocol à « avant toute authentification ». Contrat ou code à trancher par la session hôte. |
| FIX-02 | events.yaml, LIN-01 et state.yaml portent l'ancien ordre de consommation (rang 12) ; définition de RequestChecksPassed (« rangs 1 à 11 ») périmée depuis B61 (D-10), reprise le 2026-12-24 (EV-R01). |
| TIM-01 | AMB-92 : origine des 45 s du challenge fixée par D-90 (acceptation du flux) ; marge de latence réseau jusqu'à la réception par Orion à instruire, le client disposant de moins de 45 s. |
| PROP-IDE | Conventions communes dans la clé `conventions` du registre PROP-FRA : honnete(p) et sa partition des profils, liste fermée des étages de refus, fonctions et littéraux admis ; règles de check_props.py X-19 à X-25, obligatoires pour tout registre PROP-*, X-25 exigeant en outre qu'une trace de profil atteigne l'antécédent. |
<!-- END:reserves -->
