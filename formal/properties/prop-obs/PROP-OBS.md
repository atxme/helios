---
task: PROP-OBS
batch: B17
repo_sha: 4e66feec6c81f0b8c57d687652fa66038fd55304
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 5d0ba7d23c558815e2a110c85807c2fcd761faf2}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/properties/prop-schema/schema.yaml, git_blob_or_sha256: fc3d38c3865361f64e9ca574fcf8d666e8d1cd3a}
  - {path: formal/properties/prop-fra/check_props.py, git_blob_or_sha256: 11b448d37f930d5f84d45446239e77eb2918efc9}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: 4cdc8bf6c008f587a1baecf1525b8df7dcb24f0a}
  - {path: formal/properties/prop-ide/prop-ide.yaml, git_blob_or_sha256: 04191da0e2084ba1501c38dab6f1e264c3986cac}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3ea7634f4e0cb48e5617b6421431aeffda1d4504}
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}
  - {path: formal/specification/reference/spec-adversary/adversary.yaml, git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/reference/spec-interfaces/interfaces.yaml, git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade}
  - {path: formal/specification/reference/spec-gate/spec-gate.yaml, git_blob_or_sha256: 65a6a932c5647198e0881002705f7a655187e000}
  - {path: formal/specification/audit/aud-gate/gate.yaml, git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d}
  - {path: formal/validation/exp-plan/EXP-PLAN.md, git_blob_or_sha256: 7d60d3587a331332d4a93bb4747ef74b34408581}
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: 2dc218848a07a15c52b577e4e15b048373e4c0aa}
  - {path: formal/governance/corrections/fixes.yaml, git_blob_or_sha256: 6545bda5163f29f08762f060a5208e0d315eb202}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3"
command: python3 -B -I formal/properties/prop-obs/check_obs.py
bounds: n/a (énoncés de propriétés ; aucun outil de preuve, aucun build, aucun test Rust, aucune mesure)
verdict: ouverte
limits: >-
  Aucun modèle exécuté, aucune mesure faite. Un évaluateur fini contrôle les énoncés sur des traces d'exemple et de contre-exemple ; il ne prouve rien.
  Contrat lu par sections (§2, §4.1 à §4.5, §5, §6, §7.5, §7.6, §9.1, §11.2, §11.3, §13, §15.4, §16, §17, §20 à §22 ; §8 pour la ligne du transport du release) et non en entier. Rust lu seulement aux ancres citées et autour.
reviewer: à désigner
artifacts: []
---

# PROP-OBS : propriétés élémentaires d'observation et de ressources (B17)

Décomposition de `OBS-01` à `OBS-05`. Le registre qui fait foi est
[`prop-obs.yaml`](prop-obs.yaml) ; les tables ci-dessous en sont engendrées par
`check_obs.py --write`, qui les compare à chaque contrôle. Ce lot énonce : il
n'établit rien.

Trois niveaux ne se confondent pas : ce qu'un **modèle** peut établir, ce qu'une
lecture du **code** peut établir, ce que seule une **mesure** sur cible peut dire.
Un temps observable est toujours du troisième niveau.

Lecture des énoncés : `s`, `u` connexions, `p` pair, `f` empreinte du certificat
TLS, `e` étage du refus, `c` code public, `r` motif privé, `k` raison de
fermeture, `q` commande `release`, `a` source, `t` transaction, `m` mode, `τ`
temps monotone de la gateway en secondes.

## Conventions du registre

<!-- BEGIN:conventions -->
- `honnete(p)` : le poste d'Orion du pair p exécute le protocole sans corruption : ni son hôte ni sa clé ML-DSA ne sont à l'adversaire. Les événements d'Orion de la liste ci-dessous ne sont émis que pour un pair honnête. Ce qu'un pair corrompu, ou un adversaire qui détient la clé ML-DSA de p, signe n'émet aucun événement d'Orion : cela n'apparaît que comme AdversaryMessageInjected ou comme message reçu par la gateway (RequestReceived, ConfirmationReceived). Un énoncé qui exige un événement d'Orion est restreint à honnete(p), ou a un événement d'Orion dans son antécédent.
- Profils exclus (p n'est pas honnête) : ADV-PEER, ADV-C-MLDSA, ADV-C-TLS-MLDSA, ADV-IMP-04.
- Profils conservés (p reste honnête) : ADV-NET, ADV-NET-L, ADV-FAULT, ADV-TRUST, ADV-C-TLS, ADV-C-WG, ADV-G-TLS, ADV-G-MLDSA, ADV-GW-ALT, ADV-HNDL, ADV-KEM-SS, ADV-PSK-NEG, ADV-PSK-STATIC, ADV-REQ, ADV-ENR.
- Événements d'Orion : AttemptBudgetExhausted, AttemptBudgetRestored, CandidateDerivedAtOrion, ChallengeRequested, ChallengeVerifiedByOrion, ChannelAuthenticatedAtOrion, CommitReceivedByOrion, CommitVerifiedByOrion, ConfirmationSent, EnrollmentDocumentImported, EnrollmentRequestCreated, HandshakeReadByOrion, NegotiationAttemptFailed, OperatorAnchorPinned, OrionDeclaredUp, OrionDisconnectRequested, OrionFloorElevationDispatched, OrionGenerationSwitched, OrionHandshakeProofEvaluated, OrionInstallCallIssued, OrionInstallReturned, OrionNegotiationEnded, OrionNegotiationStarted, OrionPoseReferenceTaken, OrionPskExpired, OrionReceiptStored, OrionReleaseOutcomeUnknown, OrionRestoreFailed, OrionRollbackTriggered, OrionSecretZeroized, OrionTrustStateRead, OrionTrustStateUpdated, ReleaseRequestedByOrion, RenegotiationTriggered, RequestSent, ResponseVerifiedByOrion, RetryScheduled, StaleHandshakeDetectedByOrion.
- Variable libre déclarée : m. Fonctions de modèle : τ, commitment, cwg, held_global, held_source, iface, journal_reason, largest_datagram, rank_identity, rank_source, sender_key, vip_key.
- Constantes littérales admises : none, client, gateway, rejected, quic, static_psk, ml_kem, release, extra_stream, partial_frame, monotonic, applied, noop, malformed, unresolved, refused, oversized, media_type, failed, memory, storage, initial.
- Prédicats de modèle (vrais seulement pour les tuples donnés par la trace) : admitted_key, allowed_iface, dpapi_key, legitimate, observer_test, passes, sealed_key, timing_pair, timing_threshold, twin_psk, twin_refusals, twin_releases, twin_targets, twin_unadmitted, worst_case.
- Propriétés de fonction exemptées des règles X-19 à X-25 : OBS-04-P01 (fonction de lecture de trame : aucun événement du référentiel) ; OBS-04-P02 (fonction de contrôle du corps : aucun événement du référentiel) ; OBS-04-P03 (configuration statique : aucun événement du référentiel) ; OBS-04-P05 (taille des messages : aucun événement du référentiel) ; OBS-05-P01 (contenu des sorties du code : aucun événement du référentiel) ; OBS-05-P02 (copies dans le code : aucun événement du référentiel) ; OBS-05-P04 (écritures sur disque : aucun événement du référentiel) ; OBS-05-P05 (appels de bibliothèque : aucun événement du référentiel) ; OBS-05-P07 (écritures sur disque : aucun événement du référentiel).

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

## Prédicats et fonctions des énoncés

<!-- BEGIN:definitions -->
| Nom | Arité | Sens |
| --- | --- | --- |
| admitted_key | 1 | clé WireGuard d'un pair de la table d'admission |
| allowed_iface | 1 | interface autorisée par §7.6 : chaque interface WAN résolue, et wg_iface |
| commitment | 1 | engagement du PSK statique porté par la requête |
| cwg | 1 | clé WireGuard cliente portée par la requête (même projection que PROP-IDE) |
| dpapi_key | 1 | clé privée d'un poste client Windows que §17.1 et §20.2 placent sous DPAPI : WireGuard, TLS et ML-DSA-87 |
| held_global | 1 | nombre de permis tenus juste après l'acquisition par s, elle comprise ; recalculé depuis la trace (O-05) |
| held_source | 1 | nombre de permis tenus par la source de s juste après son acquisition, elle comprise ; recalculé (O-05) |
| iface | 1 | interface réseau de la gateway par laquelle le banc fait arriver la connexion s |
| journal_reason | 1 | motif que le journal protégé permet de nommer pour le refus de la connexion s ; unnamed si aucune ligne ne le nomme |
| largest_datagram | 1 | taille en octets du plus grand datagramme QUIC vu sur la connexion s |
| legitimate | 1 | connexion d'un poste honnête de la charge de référence de l'essai |
| observer_test | 1 | test que l'observateur sait calculer sur deux requêtes en clair, sans le PSK statique, par une recette sans valeur propre à une session : comparer un nonce à une constante tirée d'une session n'en est pas un ; une trace en liste quelques-uns, TAM-11 les parcourt tous |
| passes | 3 | le test x réussit sur le couple de requêtes donné |
| rank_identity | 2 | rang de s dans la fenêtre du pair auquel TlsFingerprintResolved résout son certificat, même règle ; une empreinte résolue vers none ne compte pour aucun pair ; recalculé (O-05) |
| rank_source | 2 | rang de la tentative s dans la fenêtre de sa source, de la durée donnée en secondes ; une tentative est comptée à QuicAddressValidated, donc même si elle est refusée ensuite ; la fenêtre s'ouvre à la première tentative comptée ; recalculé (O-05) |
| sealed_key | 1 | clé privée que §15.4 fait sceller au TPM : TLS et ML-DSA-87 de la gateway |
| sender_key | 1 | clé WireGuard du tunnel par lequel le banc a émis la commande q ; none pour une commande émise hors tunnel |
| timing_pair | 2 | deux refus d'une même paire à mesurer, listée dans la portée d'OBS-01-P08 |
| timing_threshold | 1 | l'écart maximal fixé par EXP-10 avant la campagne ; le contrat n'en donne aucun |
| twin_psk | 4 | deux couples (s,u) et (s',u') de sessions static_psk du même pair, mêmes identités visibles : les deux systèmes comparés ; PSK statique inchangé entre s et u, remplacé entre s' et u' (ou l'inverse) |
| twin_refusals | 2 | deux exécutions du même pair admis : même suite de messages, mêmes métadonnées publiques, toutes deux refusées dans la même phase (toutes deux avant la réponse de préparation, ou toutes deux pendant l'attente de la confirmation) ; seul le motif privé du refus diffère |
| twin_releases | 2 | deux exécutions du même pair, même commande authentifiée et bien formée ; seul l'état privé du slot diffère |
| twin_targets | 2 | deux exécutions du même pair, mêmes messages, sauf la clé WireGuard nommée, qui n'est la sienne dans aucune des deux |
| twin_unadmitted | 2 | deux connexions du même observateur, avec des certificats clients valides dont aucun n'est lié à un pair ; seule la raison de la non-admission diffère |
| vip_key | 1 | clé WireGuard du pair auquel la gateway résout la source v du tunnel |
| worst_case | 1 | connexion dont la requête et la réponse sont les plus grands messages valides (OBS-04-P05) |
<!-- END:definitions -->

## Observateurs

<!-- BEGIN:observateurs -->
| Observateur | Qui | Profils | Voit | Ne voit pas ou hors comparaison | Fiches |
| --- | --- | --- | --- | --- | --- |
| WAN | WAN anonyme, sans certificat client | ADV-NET | Retry, refus de connexion QUIC par les budgets, alertes TLS, fermetures, tailles et instants des datagrammes | aucun code public, aucune trame applicative | OBS-01-P03 (compare : sans comparaison ; exclut : temps, refus de connexion QUIC par les budgets (OBS-03)) |
| CERTIFICAT | porteur d'un certificat client valide mais non admis | ADV-REQ | la fermeture rejected de sa propre connexion | aucune trame, aucun challenge | OBS-01-P04 (compare : absence de trame, raison de fermeture QUIC ; exclut : temps) |
| PAIR | pair admis, sur ses propres connexions | ADV-PEER | codes publics, présence d'une trame, raison de fermeture QUIC, instants | journal protégé, état des autres pairs | OBS-01-P02 (compare : code public, présence d'une trame, raison de fermeture QUIC ; exclut : temps, étage internal (permis par §5.3 au seul pair admis), charge de la gateway); OBS-01-P05 (compare : étage atteint, code public, raison de fermeture QUIC ; exclut : temps); OBS-01-P08 (compare : temps ; exclut : latence du réseau, estimée par le banc); OBS-01-P09 (compare : sans comparaison ; exclut : journal protégé : lu par l'exploitant seul); OBS-02-P05 (compare : sans comparaison ; exclut : temps); OBS-02-P06 (compare : sans comparaison ; exclut : temps) |
| PAIR-OU-CERTIFICAT | l'un ou l'autre des deux précédents | ADV-PEER, ADV-REQ | le code public de ses refus, ou son absence | journal protégé | OBS-01-P01 (compare : sans comparaison ; exclut : temps) |
| API | pair admis, par son tunnel vers l'API interne | ADV-PEER | statut HTTP du release, instants | état du slot, résultat interne | OBS-01-P06 (compare : sans comparaison ; exclut : temps); OBS-02-P01 (compare : sans comparaison ; exclut : temps); OBS-02-P02 (compare : sans comparaison ; exclut : temps, effet matériel du retrait (VIE-04)); OBS-02-P03 (compare : statut HTTP ; exclut : temps); OBS-02-P04 (compare : statut HTTP ; exclut : temps, statut 500 (P03)) |
| TRANSCRIPT | détenteur ultérieur des requêtes en clair | ADV-HNDL, ADV-G-TLS | identités, identifiants, nonces et engagement statique de chaque requête | PSK statique | OBS-01-P07 (compare : tout test calculable sur les requêtes de deux sessions, engagements compris ; exclut : temps, identités visibles : clé WireGuard, certificat, nom, PSK statique divulgué (ADV-PSK-STATIC) : l'engagement devient testable, CLE-03) |
<!-- END:observateurs -->

## Couverture clause par clause

<!-- BEGIN:couverture -->
| Obligation | Clause | Texte du catalogue | Propriétés | Note |
| --- | --- | --- | --- | --- |
| OBS-01 | C01 | Les codes et formes de rejet ne révèlent pas les motifs privés | OBS-01-P01, OBS-01-P02, OBS-01-P04, OBS-01-P07, OBS-01-P09 | P01 : trace (codes possibles) ; P02 et P04 : équivalences ; P07 : signal dû à l'engagement statique ; P09 : où va le motif privé. |
| OBS-01 | C02 | Un pair admis ne choisit pas un autre pair à sonder | OBS-01-P05, OBS-01-P06 | P05 : port de négociation ; P06 : API interne. |
| OBS-01 | C03 | Définir les observations couvertes | OBS-01-P02, OBS-01-P03, OBS-01-P04 | Table des observateurs ; P03 : ce que le WAN anonyme n'obtient jamais. |
| OBS-01 | C04 | identifier les garanties temporelles qui demandent des mesures | OBS-01-P08 | Aucun modèle ne porte le temps observable. |
| OBS-02 | C01 | Les statuts du `release` respectent la convention prévue | OBS-02-P01, OBS-02-P02 |  |
| OBS-02 | C02 | notamment la réponse uniforme entre retrait réussi et commande authentifiée sans effet | OBS-02-P03, OBS-02-P04 | P03 : lecture B de CT-37, sans exception ; P04 : lecture A, échec d'écriture écarté. P03 implique P04. |
| OBS-02 | C03 | Le port de négociation public ne traite pas le `release` historique | OBS-02-P05, OBS-02-P06 |  |
| OBS-03 | C01 | Retry précède les opérations protégées par validation d'adresse | OBS-03-P01, OBS-03-P02 |  |
| OBS-03 | C02 | Les budgets par source et par identité, ainsi que le plafond global, bornent l'admission de travail dans leurs fenêtres respectives | OBS-03-P03, OBS-03-P04, OBS-03-P05, OBS-03-P06, OBS-03-P08, OBS-03-P09 | P03 à P06 : bornes tenues ; P08 : la place est rendue ; P09 : capacité mesurée. |
| OBS-03 | C03 | L'échéance absolue libère le permis sans extension par progrès partiel | OBS-03-P07 |  |
| OBS-04 | C01 | Les flux, trames, datagrammes et corps de retrait ont les limites prévues | OBS-04-P01, OBS-04-P02, OBS-04-P03 |  |
| OBS-04 | C02 | Les longueurs sont contrôlées avant allocation et les flux supplémentaires échouent | OBS-04-P01, OBS-04-P02, OBS-04-P04 |  |
| OBS-04 | C03 | Vérifier séparément la capacité requise par le pire message valide et le comportement réel de QUIC | OBS-04-P04, OBS-04-P05, OBS-04-P06 | P05 : capacité calculée ; P04 et P06 : comportement mesuré. |
| OBS-05 | C01 | Le stockage protégé des clés et l'effacement effectif des copies sont traçables aux garanties de l'OS, du TPM et des bibliothèques | OBS-05-P01, OBS-05-P02, OBS-05-P03, OBS-05-P04, OBS-05-P06, OBS-05-P07, OBS-05-P08 | Code : P01, P02, P04 (TPM, gateway), P07 (DPAPI, client) ; mesure : P03 (mémoire), P06 (TPM), P08 (DPAPI). La destruction dans le modèle est portée par CLE-05 (PROP-CLE). |
| OBS-05 | C02 | Les contrôles d'entrée FIPS prescrits | OBS-05-P05 |  |
| OBS-05 | C03 | le comportement du pare-feu sur les interfaces autorisées | OBS-05-P09, OBS-05-P10 | P09 : fermé ailleurs ; P10 : ouvert là où §7.6 le veut. Mesure par EXP-09. |
| OBS-05 | C04 | les garanties du plan de données | OBS-05-P11 | Garantie dont v5 dépend et qu'aucune autre obligation ne mesure ici : l'origine d'un paquet du tunnel (MEN-27, IFC-07.c3), par EXP-09. L'effet d'un changement de PSK reste à ETAT-03 et VIE-09, le retrait effectif à VIE-04. |
| OBS-05 | C05 | exigent les preuves ou essais propres à ces dépendances | OBS-05-P05, OBS-05-P09, OBS-05-P10, OBS-05-P11 | Bibliothèque : P05 ; pare-feu : P09, P10 ; plan de données : P11. |
<!-- END:couverture -->

## Niveaux : modèle, code, mesure

<!-- BEGIN:niveaux -->
| Fiche | Niveau | Natures | Lots | Mesure |
| --- | --- | --- | --- | --- |
| OBS-01-P01 | code | Audit | RUST-10, TAM-11 |  |
| OBS-01-P02 | modele | Équivalence, Audit | TAM-11, RUST-10 |  |
| OBS-01-P03 | code | Audit | RUST-10, TAM-11 |  |
| OBS-01-P04 | modele | Équivalence, Audit | TAM-11, RUST-10 |  |
| OBS-01-P05 | modele | Équivalence, Audit | TAM-11, RUST-10 |  |
| OBS-01-P06 | code | Audit | RUST-10, TAM-11 |  |
| OBS-01-P07 | modele | Équivalence | TAM-11 |  |
| OBS-01-P08 | mesure | Cible | EXP-10 | durée entre l'envoi de la requête et la réception du refus, par paire ; seuil : aucun dans le contrat ; EXP-10 le fixe avant la campagne ; ouverte sans mesure |
| OBS-01-P09 | code | Audit | RUST-10 |  |
| OBS-02-P01 | modele | État | TLA-10 |  |
| OBS-02-P02 | modele | État | TLA-10 |  |
| OBS-02-P03 | modele | Équivalence | TAM-11 |  |
| OBS-02-P04 | modele | Équivalence | TAM-11 |  |
| OBS-02-P05 | modele | État | TLA-10 |  |
| OBS-02-P06 | modele | État | TLA-10 |  |
| OBS-03-P01 | modele | État | TLA-11 |  |
| OBS-03-P02 | modele | État | TLA-11 |  |
| OBS-03-P03 | modele | État | TLA-11 |  |
| OBS-03-P04 | modele | État | TLA-11 |  |
| OBS-03-P05 | modele | État, Temps | TLA-11, TIM-10 |  |
| OBS-03-P06 | modele | État, Temps | TLA-11, TIM-10 |  |
| OBS-03-P07 | modele | Temps | TIM-10 |  |
| OBS-03-P08 | modele | État | TLA-11 |  |
| OBS-03-P09 | mesure | Cible | EXP-11 | nombre d'ouvertures légitimes refusées et durée d'ouverture ; seuil : aucun refus ; 10 secondes, délai d'ouverture QUIC de §4.5 ; ouverte sans mesure |
| OBS-04-P01 | code | Fonctions | RUST-05 |  |
| OBS-04-P02 | code | Fonctions | RUST-05 |  |
| OBS-04-P03 | code | Audit | RUST-05 |  |
| OBS-04-P04 | mesure | Cible | EXP-07 | raison de fermeture et données lues après l'ouverture du flux ; seuil : fermeture observée à chaque essai ; aucune requête lue sur le flux ; ouverte sans mesure |
| OBS-04-P05 | code | Fonctions | RUST-05 |  |
| OBS-04-P06 | mesure | Cible | EXP-07, EXP-11 | taille des datagrammes émis et aboutissement de la négociation ; seuil : 1200 octets ; toutes les négociations sans perte aboutissent, le taux avec pertes est relevé ; ouverte sans mesure |
| OBS-05-P01 | code | Audit | RUST-06 |  |
| OBS-05-P02 | code | Audit | RUST-06 |  |
| OBS-05-P03 | mesure | Cible | EXP-08 | occurrences du secret connu du banc dans l'image mémoire ; seuil : zéro occurrence ; ouverte sans mesure |
| OBS-05-P04 | code | Audit | RUST-06 |  |
| OBS-05-P05 | code | Audit | RUST-07 |  |
| OBS-05-P06 | mesure | Cible | EXP-08 | clés privées lues ou descellées à partir de la copie ; seuil : zéro clé ; ouverte sans mesure |
| OBS-05-P07 | code | Audit | RUST-06 |  |
| OBS-05-P08 | mesure | Cible | EXP-08 | clés privées clientes lues à partir de la copie ; seuil : zéro clé ; ouverte sans mesure |
| OBS-05-P09 | mesure | Cible | EXP-09 | réponses au paquet initial, par interface et par famille d'adresses ; seuil : zéro réponse hors des WAN et de wg_iface ; ouverte sans mesure |
| OBS-05-P10 | mesure | Cible | EXP-09 | sondes abouties, par interface autorisée et par famille d'adresses ; seuil : toutes les sondes ; ouverte sans mesure |
| OBS-05-P11 | mesure | Cible | EXP-09 | commandes reçues dont la source n'est pas la VIP de l'émetteur ; seuil : zéro commande ; ouverte sans mesure |
<!-- END:niveaux -->

## Bornes du contrat

<!-- BEGIN:bornes -->
| Borne | Par | Grandeur | Valeur | Section | Texte du contrat | Tenue (modèle ou code) | Mesurée (cible) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B-01 | gateway | négociations simultanées | 128 | §4.5 | \| **négociations** simultanées \| 128 \| | OBS-03-P03 | OBS-03-P09 |
| B-02 | source | négociations simultanées | 32 | §4.5 | \| négociations simultanées par adresse \| 32, par IPv4 ou préfixe IPv6 /64 \| | OBS-03-P04 | OBS-03-P09 |
| B-03 | source | handshakes par fenêtre de 60 secondes | 32 | §4.5 | \| handshakes par adresse \| 32 par fenêtre de 60 secondes, par IPv4 ou préfixe IPv6 /64 \| | OBS-03-P05 | OBS-03-P09 |
| B-04 | identité | négociations par fenêtre de 60 secondes | 8 | §4.5 | \| négociations par identité admise \| 8 par fenêtre de 60 secondes \| | OBS-03-P06 | aucune : EXP-11 peut la constater sur cible, mais le contrat ne revendique aucune capacité à ce titre |
| B-05 | connexion | durée absolue après Retry, en secondes | 90 | §4.5 | \| durée absolue d'une connexion après Retry \| 90 secondes, non renouvelable \| | OBS-03-P07 | aucune : EXP-11 peut constater la libération sur cible, mais le contrat ne fixe pas de tolérance |
| B-06 | connexion | octets d'une trame | 65536 | §4.1 | \| taille maximale d'une trame \| 65536 octets \| | OBS-04-P01 | OBS-04-P06 |
| B-07 | connexion | flux bidirectionnels du client | 1 | §4.1 | \| flux bidirectionnels initiés par le client \| 1 exactement \| | OBS-04-P03 | OBS-04-P04 |
| B-08 | connexion | flux unidirectionnels | 0 | §4.1 | \| flux unidirectionnels \| 0 \| | OBS-04-P03 | OBS-04-P04 |
| B-09 | connexion | fenêtre de réception, en octets | 196620 | §4.1 | 196620 octets, soit trois trames de 4 + 65536 octets | OBS-04-P03 | OBS-04-P06 |
| B-10 | connexion | octets d'un datagramme | 1200 | §4.1 | \| taille maximale d'un datagramme QUIC \| 1200 octets \| | OBS-04-P03 | OBS-04-P06 |
| B-11 | requête HTTP | octets du corps de release | 32768 | §7.5 | Le corps, borné à 32 Kio avant désérialisation | OBS-04-P02 | aucune : contrôle de code seul ; aucun comportement de plateforme n'est en jeu |
<!-- END:bornes -->

## Propriétés et atteignabilités

<!-- BEGIN:proprietes -->
### OBS-01

#### OBS-01-P01 : Le code public d'un refus est rejected, internal ou absent, selon une règle fixe, jamais protocol.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : RUST-10, TAM-11.
Contrat : §5.3.
Adversaire : ADV-PEER, ADV-REQ. Obtient : ses propres clés et ses propres connexions (pair admis), ou un certificat valide non admis. Présente : toute suite de messages, bien ou mal formés.

```text
∀ s,e,c,r,i. RequestRejected(s,e,c,r)@i ⇒ (e = internal ∧ c = internal) ∨ (e ≠ internal ∧ e ≠ peer ∧ c = rejected) ∨ ((e = peer ∨ e = protocol) ∧ c = none)
```

- Portée : une connexion par refus ; none signifie fermeture sans trame ; internal est l'étage des deux seuls cas de §5.3 : génération épuisée, échec de la pose ou panne après elle.
- Trace nominale : Voir OBS-01-E01.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E01.
- Réfutation : Un refus reçoit protocol, ou un refus de fond reçoit internal, ou un certificat non admis reçoit une trame.
- Mutation : Répondre par le motif interne du gestionnaire sans passer par la table de §5.3. Attendu : OBS-01-P01 contredite ; OBS-01-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:733`, `crates/aether-key-negotiation/src/server.rs:386`). refuse ramène Protocol à Rejected ; un certificat non admis et une trame indécodable ferment sans trame.

#### OBS-01-P02 : Deux exécutions du même pair admis qui ne diffèrent que par le motif privé du refus donnent le même code et la même fermeture.

Natures : Équivalence, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : TAM-11, RUST-10.
Contrat : §5.3.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : deux fois la même suite de messages, l'état privé de la gateway changeant entre les deux.

```text
∀ s,s',e,e',c,c',r,r',k,i,j,u. twin_refusals(s,s') ∧ RequestRejected(s,e,c,r)@i ∧ RequestRejected(s',e',c',r')@j ∧ e ≠ internal ∧ e' ≠ internal ∧ QuicConnectionClosed(s,gateway,k)@u ⇒ c = c' ∧ (∃ v. QuicConnectionClosed(s',gateway,k)@v)
```

- Portée : deux exécutions du même pair, même suite de messages envoyés, refusées dans la même phase : toutes deux avant la réponse de préparation, ou toutes deux pendant l'attente de la confirmation (§5.3 n'uniformise la raison de fermeture que dans la première).
- Trace nominale : Voir OBS-01-E01.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E01.
- Réfutation : Deux refus jumeaux, l'un pour signature invalide, l'autre pour plancher, ferment avec deux raisons ou deux codes différents.
- Mutation : La raison de fermeture QUIC nomme l'étage du refus. Attendu : OBS-01-P02 contredite ; OBS-01-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:717`, `crates/aether-key-negotiation/src/server.rs:658`). Une constante unique sert de raison de fermeture avant la réponse ; une autre après.

#### OBS-01-P03 : Un code public n'atteint qu'une connexion dont le certificat est résolu vers un pair admis.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : RUST-10, TAM-11.
Contrat : §5.3.
Adversaire : ADV-NET. Obtient : rien : aucune clé. Présente : des paquets sur le port public pendant qu'un pair admis est refusé.

```text
∀ s,e,c,r,i. RequestRejected(s,e,c,r)@i ∧ c ≠ none ⇒ ∃ f,p,j,k. ChannelAuthenticatedAtGateway(s,f,client)@j ∧ TlsFingerprintResolved(s,f,p)@k ∧ p ≠ none ∧ j < k ∧ k < i
```

- Portée : une connexion ; le WAN anonyme et le porteur d'un certificat non admis ne voient que Retry, alertes TLS et fermetures.
- Trace nominale : Voir OBS-01-E01.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E01.
- Réfutation : Un code public est émis sur une connexion sans certificat admis.
- Mutation : Répondre par une trame d'erreur avant la résolution de l'empreinte. Attendu : OBS-01-P03 contredite ; OBS-01-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:378`, `crates/aether-key-negotiation/src/server.rs:419`). La résolution précède accept_bi et toute écriture de trame.

#### OBS-01-P04 : Deux porteurs d'un certificat non admis reçoivent la même fermeture, quel que soit le motif.

Natures : Équivalence, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : TAM-11, RUST-10.
Contrat : §5.3.
Adversaire : ADV-REQ. Obtient : des certificats clients valides, jamais admis ou dont l'admission a été retirée. Présente : une connexion par certificat.

```text
∀ s,s',f,f',k,i,j,u. twin_unadmitted(s,s') ∧ TlsFingerprintResolved(s,f,none)@i ∧ TlsFingerprintResolved(s',f',none)@j ∧ QuicConnectionClosed(s,gateway,k)@u ⇒ ∃ v. QuicConnectionClosed(s',gateway,k)@v
```

- Portée : deux connexions dont le certificat est signé par la CA cliente et n'est lié à aucun pair.
- Trace nominale : Voir OBS-01-E02.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E02.
- Réfutation : Un certificat révoqué et un certificat inconnu ferment avec deux raisons différentes.
- Mutation : Fermer un certificat révoqué avec une raison propre. Attendu : OBS-01-P04 contredite ; OBS-01-E02 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:386`). Une seule branche ferme toute empreinte non résolue, avec la raison rejected.

#### OBS-01-P05 : Nommer la clé d'un autre pair donne le même refus, que cette clé soit admise ou inconnue.

Natures : Équivalence, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : TAM-11, RUST-10.
Contrat : §5.3.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis) ; les clés WireGuard publiques d'autres pairs. Présente : une requête signée par lui qui nomme la clé d'un autre pair, puis une clé inconnue.

```text
∀ s,s',t,t',req,req',e,e',c,c',r,r',k,h,l,i,j,u. twin_targets(s,s') ∧ RequestReceived(s,t;req)@h ∧ RequestReceived(s',t';req')@l ∧ admitted_key(cwg(req)) ∧ ¬ admitted_key(cwg(req')) ∧ RequestRejected(s,e,c,r)@i ∧ RequestRejected(s',e',c',r')@j ∧ QuicConnectionClosed(s,gateway,k)@u ⇒ e = e' ∧ c = c' ∧ (∃ v. QuicConnectionClosed(s',gateway,k)@v)
```

- Portée : deux connexions du même pair ; les deux requêtes nomment une clé autre que la sienne ; seule la première nomme un pair admis.
- Trace nominale : Voir OBS-01-E03.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E03.
- Réfutation : La requête qui nomme un pair admis atteint un étage plus lointain que celle qui nomme une clé inconnue.
- Mutation : Chercher le pair par la clé de la requête avant de la comparer à celle du pair résolu. Attendu : OBS-01-P05 contredite ; OBS-01-E03 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:555`). Le serveur compare la clé de la requête à celle du pair résolu par mTLS avant d'appeler le gestionnaire.

#### OBS-01-P06 : Un release qui nomme la clé d'un autre pair n'atteint aucun slot et ne reçoit ni 204 ni 500.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22, MEN-20. Lots porteurs : RUST-10, TAM-11.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis) ; la clé publique et un identifiant de transaction d'un autre pair. Présente : un release signé par lui, par son tunnel, qui nomme l'autre pair.

```text
∀ v,x,g,t,q,y,z,i,j. ReleaseReceivedByGateway(v,x,g,t;q)@i ∧ vip_key(v) ≠ x ∧ ReleaseResponded(y,z;q)@j ⇒ y ≠ 204 ∧ y ≠ 500 ∧ ¬ (∃ p,n,k. ReleaseApplied(p,t,n;q)@k) ∧ ¬ (∃ p,a,b,k. ReleaseNoOp(p,t,a,b;q)@k)
```

- Portée : une commande de retrait par le tunnel, source résolue vers un pair.
- Trace nominale : Voir OBS-01-E05.
- Hypothèses : HYP-08 (le tunnel authentifie la clé WireGuard de la source ; la résolution de la VIP vers un pair relève du déploiement (MEN-27)) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E05.
- Réfutation : Un release qui nomme un autre pair reçoit 204, ou agit sur le slot de ce pair.
- Mutation : Appliquer le retrait au pair nommé par le corps. Attendu : OBS-01-P06 contredite ; OBS-01-E05 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/heliosd/src/key_negotiation/protocol.rs:873`). Le corps est comparé à la clé résolue par la VIP avant toute lecture de slot.

#### OBS-01-P07 : Aucun test de l'observateur sur les requêtes de deux sessions du même pair ne distingue un PSK statique inchangé d'un PSK remplacé.

Natures : Équivalence. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-14. Lots porteurs : TAM-11.
Contrat : §9.1.
Adversaire : ADV-HNDL, ADV-G-TLS. Obtient : les requêtes en clair : déchiffrement différé du transport classique, ou clé TLS de la gateway ; jamais le PSK statique. Présente : rien : il calcule sur les requêtes de sessions séparées.

```text
∀ s,u,s',u',req1,req2,req3,req4,x,a,b,c,d. twin_psk(s,u,s',u') ∧ RequestSent(s,_;_,_,_,static_psk,req1)@a ∧ RequestSent(u,_;_,_,_,static_psk,req2)@b ∧ RequestSent(s',_;_,_,_,static_psk,req3)@c ∧ RequestSent(u',_;_,_,_,static_psk,req4)@d ∧ observer_test(x) ∧ ¬ (∃ w,g,z,n,f,l. SecretDisclosed(static_psk,w,g,z,n,f)@l) ⇒ (passes(x,req1,req2) ⇒ passes(x,req3,req4)) ∧ (passes(x,req3,req4) ⇒ passes(x,req1,req2))
```

- Portée : équivalence observationnelle de deux systèmes identiques sauf en un point : dans l'un, les deux sessions du pair emploient le même PSK statique ; dans l'autre, il a été remplacé entre elles. Les identités visibles sont les mêmes des deux côtés. TAM-11 la modélise par diff sur le PSK de la seconde session ; x parcourt tous les tests que l'observateur peut calculer sur les deux requêtes entières par une recette sans valeur propre à une session (aucun nonce, identifiant ou instant d'une session donnée écrit comme constante), sans se limiter à l'égalité des engagements ; aucune divulgation d'un PSK statique, à aucun instant.
- Trace nominale : Voir OBS-01-E04.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)) ; HYP-13 (HMAC-SHA-256 est une PRF pour une clé tirée par le pipeline de §4.3) ; HC-15 (le PSK statique reste une clé de PRF malgré son second usage dans WireGuard).
- Atteignabilité : OBS-01-E04.
- Réfutation : Un test réussit sur deux sessions à PSK inchangé et échoue sur deux sessions à PSK remplacé, ou l'inverse : égalité des engagements, ou égalité d'une partie seulement.
- Mutation : Deux mutants, dont chacun doit suffire : (a) l'engagement de la v4, SHA-256 du PSK ; (b) un engagement formé de SHA-256 du PSK suivi de l'identifiant de transaction, dont toutes les valeurs diffèrent mais dont la partie stable relie les sessions. Attendu : OBS-01-P07 contredite ; OBS-01-E04 reste atteinte.
- Rust : non_examinée. Non examinée par ce lot : le calcul de l'engagement est porté par CLE-03 (RUST-06).

#### OBS-01-P08 : L'écart de durée entre deux refus appariés reste sous le seuil fixé avant la mesure.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : EXP-10.
Contrat : §5.3.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : des séries de requêtes refusées, chronométrées de son côté.

```text
∀ s,s',t,t',e,e',c,c',r,r',x,i,j,k,l. timing_pair(s,s') ∧ timing_threshold(x) ∧ RequestReceived(s,t;_)@i ∧ RequestRejected(s,e,c,r)@j ∧ RequestReceived(s',t';_)@k ∧ RequestRejected(s',e',c',r')@l ⇒ |τ(j) - τ(i) - τ(l) + τ(k)| ≤ x
```

- Portée : paires à mesurer : challenge invalide contre signature invalide ; plancher contre certificat non admis ; clé d'un pair admis contre clé inconnue (P05) ; en complément hors obligation, release effectif contre sans effet (OBS-02).
- Trace nominale : Voir OBS-01-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)) ; HYP-15 (horloge monotone de la gateway, suspension comprise).
- Atteignabilité : OBS-01-E01.
- Réfutation : Une paire dont les distributions de durée se séparent de plus que le seuil.
- Mutation : Ajouter une attente fixe sur un seul des deux chemins : le banc doit la détecter. Attendu : OBS-01-P08 contredite ; OBS-01-E01 reste atteinte.
- Rust : non_examinée. Sans objet : le contrat ne revendique pas un temps constant (§17.3, §21).

#### OBS-01-P09 : Le motif réel de chaque refus est nommé dans le journal protégé.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22, MEN-25. Lots porteurs : RUST-10.
Contrat : §5.3.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : des confirmations invalides, muettes ou étrangères.

```text
∀ s,e,c,r,i. RequestRejected(s,e,c,r)@i ⇒ journal_reason(s) = r
```

- Portée : un refus par connexion ; journal_reason(s) est le motif que les lignes du journal permettent de nommer pour cette connexion.
- Trace nominale : Voir OBS-01-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-01-E01.
- Réfutation : Un refus dont le journal ne dit que « refusé », ou rien.
- Mutation : Supprimer la ligne de journal d'une branche de refus. Attendu : OBS-01-P09 contredite ; OBS-01-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:781`, `crates/heliosd/src/key_negotiation/protocol.rs:566`). La plupart des branches nomment leur motif ; huit cas ne le font pas (F-01).

#### OBS-01-E01 : Deux requêtes du même pair sont refusées pour deux motifs privés différents.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : EXP-10, RUST-10, TAM-11.
Contrat : §5.3, §13 étape 4.
Adversaire : ADV-PEER, ADV-NET, ADV-REQ. Obtient : ses propres clés. Présente : deux requêtes fautives.

```text
∃ s,s',e,e',r,r',k,i,j,l,n,u,v. RequestReceived(s,_;_)@l ∧ RequestRejected(s,e,rejected,r)@i ∧ RequestReceived(s',_;_)@n ∧ RequestRejected(s',e',rejected,r')@j ∧ r ≠ r' ∧ QuicConnectionClosed(s,gateway,k)@u ∧ QuicConnectionClosed(s',gateway,k)@v ∧ s ≠ s'
```

- Portée : deux connexions du même pair.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestReceived(s1,t1;r1) ; 7. RequestRejected(s1,signature,rejected,bad_signature) ; 8. QuicConnectionClosed(s1,gateway,negotiation_rejected) ; 9. NegotiationPermitReleased(s1,closed) ; 10. QuicAddressValidated(a1,s2) ; 11. NegotiationPermitAcquired(s2) ; 12. ChannelAuthenticatedAtGateway(s2,f1,client) ; 13. TlsFingerprintResolved(s2,f1,p1) ; 14. ChallengeIssued(g1,s2,c2,b1,p1) ; 15. RequestReceived(s2,t2;r2) ; 16. RequestRejected(s2,floor,rejected,below_floor) ; 17. QuicConnectionClosed(s2,gateway,negotiation_rejected) ; 18. NegotiationPermitReleased(s2,closed)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-01-E02 : Deux certificats non admis, l'un inconnu, l'autre révoqué, sont fermés sans trame.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : RUST-10, TAM-11.
Contrat : §5.3.
Adversaire : ADV-REQ. Obtient : deux certificats clients non admis. Présente : une connexion par certificat.

```text
∃ s,s',f,f',k,i,j,u,v. TlsFingerprintResolved(s,f,none)@i ∧ TlsFingerprintResolved(s',f',none)@j ∧ f ≠ f' ∧ QuicConnectionClosed(s,gateway,k)@u ∧ QuicConnectionClosed(s',gateway,k)@v
```

- Portée : deux connexions.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f8,client) ; 4. TlsFingerprintResolved(s1,f8,none) ; 5. RequestRejected(s1,peer,none,unknown_fingerprint) ; 6. QuicConnectionClosed(s1,gateway,rejected_no_frame) ; 7. NegotiationPermitReleased(s1,closed) ; 8. QuicAddressValidated(a1,s2) ; 9. NegotiationPermitAcquired(s2) ; 10. ChannelAuthenticatedAtGateway(s2,f9,client) ; 11. TlsFingerprintResolved(s2,f9,none) ; 12. RequestRejected(s2,peer,none,revoked_peer) ; 13. QuicConnectionClosed(s2,gateway,rejected_no_frame) ; 14. NegotiationPermitReleased(s2,closed)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-01-E03 : Un pair nomme la clé d'un autre pair admis, puis une clé inconnue : deux refus.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22. Lots porteurs : RUST-10, TAM-11.
Contrat : §5.3, §13 étape 4.
Adversaire : ADV-PEER. Obtient : la clé publique d'un autre pair. Présente : deux requêtes qui nomment une clé étrangère.

```text
∃ s,s',t,t',req,req',e,e',k,h,l,i,j,u. RequestReceived(s,t;req)@h ∧ RequestReceived(s',t';req')@l ∧ admitted_key(cwg(req)) ∧ ¬ admitted_key(cwg(req')) ∧ RequestRejected(s,e,rejected,_)@i ∧ RequestRejected(s',e',rejected,_)@j ∧ QuicConnectionClosed(s,gateway,k)@u
```

- Portée : deux connexions du même pair.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestReceived(s1,t1;r1) ; 7. RequestRejected(s1,wireguard_key,rejected,foreign_key) ; 8. QuicConnectionClosed(s1,gateway,negotiation_rejected) ; 9. NegotiationPermitReleased(s1,closed) ; 10. QuicAddressValidated(a1,s2) ; 11. NegotiationPermitAcquired(s2) ; 12. ChannelAuthenticatedAtGateway(s2,f1,client) ; 13. TlsFingerprintResolved(s2,f1,p1) ; 14. ChallengeIssued(g1,s2,c2,b1,p1) ; 15. RequestReceived(s2,t2;r2) ; 16. RequestRejected(s2,wireguard_key,rejected,foreign_key) ; 17. QuicConnectionClosed(s2,gateway,negotiation_rejected) ; 18. NegotiationPermitReleased(s2,closed)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-01-E04 : Deux sessions à PSK statique inchangé et deux sessions à PSK remplacé, quatre engagements distincts ; le test des identités visibles réussit des deux côtés.

Natures : Atteignabilité. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-14. Lots porteurs : TAM-11.
Contrat : §9.1.
Adversaire : ADV-HNDL, ADV-G-TLS. Obtient : les requêtes en clair. Présente : rien.

```text
∃ s,u,s',u',p,v,q,q',req1,req2,req3,req4,x,a,b,c,d,l,l2,i,j. StaticPskConfigured(v,q)@i ∧ RequestSent(s,_;_,_,_,static_psk,req1)@a ∧ RequestSent(u,_;_,_,_,static_psk,req2)@b ∧ RequestSent(s',_;_,_,_,static_psk,req3)@c ∧ StaticPskConfigured(v,q')@j ∧ RequestSent(u',_;_,_,_,static_psk,req4)@d ∧ q ≠ q' ∧ commitment(req1) ≠ commitment(req2) ∧ commitment(req3) ≠ commitment(req4) ∧ i < a ∧ a < b ∧ b < c ∧ c < j ∧ j < d ∧ ChallengeIssued(_,s,_,_,p)@l ∧ ChallengeIssued(_,u',_,_,p)@l2 ∧ honnete(p) ∧ observer_test(x) ∧ passes(x,req1,req2) ∧ passes(x,req3,req4)
```

- Portée : quatre sessions d'un même pair ; le PSK configuré change entre la troisième et la quatrième.
- Trace nominale : 1. StaticPskConfigured(K1,q1) ; 2. QuicAddressValidated(a1,s1) ; 3. NegotiationPermitAcquired(s1) ; 4. ChannelAuthenticatedAtGateway(s1,f1,client) ; 5. TlsFingerprintResolved(s1,f1,p1) ; 6. ChallengeIssued(g1,s1,c1,b1,p1) ; 7. RequestSent(s1,t1;c1,G1,1000,static_psk,r1) ; 8. QuicConnectionClosed(s1,gateway,closed) ; 9. NegotiationPermitReleased(s1,closed) ; 10. QuicAddressValidated(a1,s2) ; 11. NegotiationPermitAcquired(s2) ; 12. ChannelAuthenticatedAtGateway(s2,f1,client) ; 13. TlsFingerprintResolved(s2,f1,p1) ; 14. ChallengeIssued(g1,s2,c2,b1,p1) ; 15. RequestSent(s2,t2;c2,G1,2000,static_psk,r2) ; 16. QuicConnectionClosed(s2,gateway,closed) ; 17. NegotiationPermitReleased(s2,closed) ; 18. QuicAddressValidated(a1,s3) ; 19. NegotiationPermitAcquired(s3) ; 20. ChannelAuthenticatedAtGateway(s3,f1,client) ; 21. TlsFingerprintResolved(s3,f1,p1) ; 22. ChallengeIssued(g1,s3,c3,b1,p1) ; 23. RequestSent(s3,t3;c3,G1,3000,static_psk,r3) ; 24. QuicConnectionClosed(s3,gateway,closed) ; 25. NegotiationPermitReleased(s3,closed) ; 26. StaticPskConfigured(K1,q2) ; 27. QuicAddressValidated(a1,s4) ; 28. NegotiationPermitAcquired(s4) ; 29. ChannelAuthenticatedAtGateway(s4,f1,client) ; 30. TlsFingerprintResolved(s4,f1,p1) ; 31. ChallengeIssued(g1,s4,c4,b1,p1) ; 32. RequestSent(s4,t4;c4,G1,4000,static_psk,r4)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-01-E05 : Un release qui nomme un autre pair reçoit 403.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20. Lots porteurs : RUST-10, TAM-11.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : la clé et l'identifiant de transaction d'un autre pair. Présente : un release par son propre tunnel.

```text
∃ v,x,g,t,q,i,j. ReleaseReceivedByGateway(v,x,g,t;q)@i ∧ vip_key(v) ≠ x ∧ ReleaseResponded(403,_;q)@j ∧ i < j
```

- Portée : une commande.
- Trace nominale : 1. ReleaseReceivedByGateway(v1,K2,G1,t2;q1) ; 2. ReleaseResponded(403,refused;q1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

### OBS-02

#### OBS-02-P01 : Chaque résultat interne d'un release a un seul statut, celui de la table de §7.5.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20, MEN-22. Lots porteurs : TLA-10.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : toute commande par son tunnel.

```text
∀ y,z,q,i. ReleaseResponded(y,z;q)@i ⇒ ((z = applied ∨ z = noop) ∧ y = 204) ∨ (z = malformed ∧ y = 400) ∨ (z = unresolved ∧ y = 401) ∨ (z = refused ∧ y = 403) ∨ (z = oversized ∧ y = 413) ∨ (z = media_type ∧ y = 415) ∨ (z = failed ∧ y = 500)
```

- Portée : une réponse par commande.
- Trace nominale : Voir OBS-02-E01, OBS-02-E03.
- Hypothèses : HYP-08 (le tunnel authentifie la clé WireGuard de la source ; la résolution de la VIP vers un pair relève du déploiement (MEN-27)).
- Atteignabilité : OBS-02-E01, OBS-02-E03.
- Réfutation : Une commande sans effet reçoit 404, ou un échec d'écriture reçoit 204.
- Mutation : Rendre un statut propre au slot vide. Attendu : OBS-02-P01 contredite ; OBS-02-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/helios-api/src/key_negotiation.rs:238`, `crates/helios-api/src/lib.rs:992`). Quatre classes de résultat du gestionnaire, trois refus de forme avant lui.

#### OBS-02-P02 : Un 204 suit le traitement : le retrait appliqué ou le constat sans effet de cette même commande.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20, MEN-25. Lots porteurs : TLA-10.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : un release valide.

```text
∀ z,q,i. ReleaseResponded(204,z;q)@i ⇒ (z = applied ∧ (∃ p,t,n,j. ReleaseApplied(p,t,n;q)@j ∧ j < i)) ∨ (z = noop ∧ (∃ p,t,a,b,j. ReleaseNoOp(p,t,a,b;q)@j ∧ j < i))
```

- Portée : une commande.
- Trace nominale : Voir OBS-02-E01, OBS-02-E03.
- Hypothèses : HYP-08 (le tunnel authentifie la clé WireGuard de la source ; la résolution de la VIP vers un pair relève du déploiement (MEN-27)).
- Atteignabilité : OBS-02-E01, OBS-02-E03.
- Réfutation : Un 204 émis avant la décision, ou sans qu'aucune décision ait été prise.
- Mutation : Répondre 204 dès la vérification de la signature. Attendu : OBS-02-P02 contredite ; OBS-02-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/heliosd/src/key_negotiation/protocol.rs:926`). Le statut est rendu après release_owned_slot.

#### OBS-02-P03 : Une même commande authentifiée reçoit le même statut quel que soit l'état du slot.

Natures : Équivalence. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22, MEN-20. Lots porteurs : TAM-11.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : deux fois la même commande.

```text
∀ q,q',y,y',z,z',i,j. twin_releases(q,q') ∧ ReleaseResponded(y,z;q)@i ∧ ReleaseResponded(y',z';q')@j ⇒ y = y'
```

- Portée : deux exécutions, même pair, même commande authentifiée et bien formée ; seul l'état privé du slot diffère ; aucun résultat écarté.
- Trace nominale : Voir OBS-02-E01, OBS-02-E03.
- Hypothèses : HYP-08 (le tunnel authentifie la clé WireGuard de la source ; la résolution de la VIP vers un pair relève du déploiement (MEN-27)) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-02-E01, OBS-02-E03.
- Réfutation : Slot détenu par la commande et écriture en échec : 500 ; slot vide : 204.
- Mutation : Rendre 409 quand le slot appartient à une autre transaction. Attendu : OBS-02-P03 contredite ; OBS-02-E01 reste atteinte.
- Rust : examinée à `ce55dac4` (`crates/heliosd/src/key_negotiation/transaction.rs:1390`). Tout échec de release_owned_slot, qui dépend du slot, est journalisé et rend Ok(()), donc 204 ; 500 ne vient plus que de l'horloge, lue avant le slot.

#### OBS-02-P04 : Hors échec du plan de données, retrait appliqué et commande sans effet reçoivent le même statut.

Natures : Équivalence. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-22, MEN-20. Lots porteurs : TAM-11.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : deux fois la même commande.

```text
∀ q,q',y,y',z,z',i,j. twin_releases(q,q') ∧ ReleaseResponded(y,z;q)@i ∧ ReleaseResponded(y',z';q')@j ∧ z ≠ failed ∧ z' ≠ failed ⇒ y = y'
```

- Portée : comme OBS-02-P03, résultat failed écarté.
- Trace nominale : Voir OBS-02-E01, OBS-02-E03.
- Hypothèses : HYP-08 (le tunnel authentifie la clé WireGuard de la source ; la résolution de la VIP vers un pair relève du déploiement (MEN-27)) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-02-E01, OBS-02-E03.
- Réfutation : Le retrait appliqué reçoit 200 et la commande sans effet 204.
- Mutation : Rendre 200 pour un retrait appliqué. Attendu : OBS-02-P04 contredite ; OBS-02-E01 reste atteinte.
- Rust : examinée à `ce55dac4` (`crates/heliosd/src/key_negotiation/protocol.rs:998`). Ok(true), Ok(false) et l'échec journalisé rendent tous trois Ok(()), donc 204.

#### OBS-02-P05 : Un release présenté sur le port de négociation n'est jamais traité comme une commande de retrait.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20. Lots porteurs : TLA-10.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : l'ancien message release sur sa connexion QUIC.

```text
∀ s,v,x,g,t,q,i,j. AdversaryMessageInjected(quic,release,s)@i ∧ ReleaseReceivedByGateway(v,x,g,t;q)@j ⇒ v ≠ s
```

- Portée : une connexion QUIC et l'API interne ; la source d'une commande traitée est une VIP, jamais une connexion.
- Trace nominale : Voir OBS-02-E02, OBS-02-E04.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-02-E02, OBS-02-E04.
- Réfutation : Une commande de retrait a pour source une connexion QUIC.
- Mutation : Décoder encore la variante release de la v4 sur le flux QUIC. Attendu : OBS-02-P05 contredite ; OBS-02-E02 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/framing.rs:21`). Le vocabulaire QUIC ne contient aucune variante release.

#### OBS-02-P06 : Avant la demande, un release sur QUIC ferme la connexion sans trame.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20, MEN-22. Lots porteurs : TLA-10.
Contrat : §5.3.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : l'ancien message release à la place de la requête.

```text
∀ s,e,c,r,i,j. AdversaryMessageInjected(quic,release,s)@i ∧ RequestRejected(s,e,c,r)@j ∧ i < j ∧ ¬ (∃ t,w. RequestReceived(s,t;_)@w ∧ w < j) ⇒ e = protocol ∧ c = none
```

- Portée : une connexion d'un pair admis, avant toute requête ; après la requête, l'étage confirmation s'applique (OBS-01-P01).
- Trace nominale : Voir OBS-02-E02, OBS-02-E04.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-02-E02, OBS-02-E04.
- Réfutation : Le release reçoit un code public.
- Mutation : Répondre rejected à un type de message inconnu. Attendu : OBS-02-P06 contredite ; OBS-02-E02 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:443`). L'erreur de décodage remonte sans écrire de trame.

#### OBS-02-E01 : Une commande retire le slot, la même commande ensuite est sans effet ; deux 204.

Natures : Atteignabilité. Modes : ml_kem. Menaces : MEN-20. Lots porteurs : TAM-11, TLA-10.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : deux fois la même commande.

```text
∃ p,t,q,q',i,j,k,l. ReleaseApplied(p,t,_;q)@i ∧ ReleaseResponded(204,applied;q)@j ∧ ReleaseNoOp(p,t,_,_;q')@k ∧ ReleaseResponded(204,noop;q')@l ∧ i < j ∧ j < k ∧ k < l
```

- Portée : un pair de slot ml_kem committé, deux commandes ; ml_kem seulement, car le release n'a d'effet que sur un tel slot (§7.5).
- Trace nominale : 1. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 2. ReleaseApplied(p1,t1,7;q1) ; 3. ReleaseResponded(204,applied;q1) ; 4. ReleaseReceivedByGateway(v1,K1,G1,t1;q2) ; 5. ReleaseNoOp(p1,t1,empty,not_owner;q2) ; 6. ReleaseResponded(204,noop;q2)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-02-E02 : Le release sur QUIC est refusé, le même par le tunnel est appliqué.

Natures : Atteignabilité. Modes : ml_kem. Menaces : MEN-20. Lots porteurs : TLA-10.
Contrat : §5.3, §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : le même retrait par les deux chemins.

```text
∃ s,v,q,r,i,j,k,l. AdversaryMessageInjected(quic,release,s)@i ∧ RequestRejected(s,protocol,none,r)@j ∧ i < j ∧ ReleaseReceivedByGateway(v,_,_,_;q)@k ∧ ReleaseResponded(204,applied;q)@l ∧ k < l
```

- Portée : une connexion et une commande ; ml_kem seulement (§7.5).
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. AdversaryMessageInjected(quic,release,s1) ; 6. RequestRejected(s1,protocol,none,unknown_message) ; 7. QuicConnectionClosed(s1,gateway,empty) ; 8. NegotiationPermitReleased(s1,closed) ; 9. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 10. ReleaseApplied(p1,t1,7;q1) ; 11. ReleaseResponded(204,applied;q1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-02-E03 : En static_psk, la même commande arrive pendant une préparation, puis sur un slot configured_static : deux fois sans effet, deux 204.

Natures : Atteignabilité. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20. Lots porteurs : TAM-11, TLA-10.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : deux fois la même commande.

```text
∃ p,t,x,y,q,q',i,j,k,l. ReleaseNoOp(p,t,x,_;q)@i ∧ ReleaseResponded(204,noop;q)@j ∧ ReleaseNoOp(p,t,y,_;q')@k ∧ ReleaseResponded(204,noop;q')@l ∧ x ≠ y ∧ i < j ∧ j < k ∧ k < l
```

- Portée : un pair static_psk, deux commandes qu'un poste conforme n'enverrait pas mais qu'un pair malveillant peut signer.
- Trace nominale : 1. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 2. ReleaseNoOp(p1,t1,preparing,not_owner;q1) ; 3. ReleaseResponded(204,noop;q1) ; 4. ReleaseReceivedByGateway(v1,K1,G1,t1;q2) ; 5. ReleaseNoOp(p1,t1,configured_static,not_owner;q2) ; 6. ReleaseResponded(204,noop;q2)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-02-E04 : En static_psk, le release sur QUIC est refusé, le même par le tunnel est sans effet.

Natures : Atteignabilité. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-20. Lots porteurs : TLA-10.
Contrat : §5.3, §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : le même retrait par les deux chemins.

```text
∃ s,v,q,r,i,j,k,l. AdversaryMessageInjected(quic,release,s)@i ∧ RequestRejected(s,protocol,none,r)@j ∧ i < j ∧ ReleaseReceivedByGateway(v,_,_,_;q)@k ∧ ReleaseResponded(204,noop;q)@l ∧ k < l
```

- Portée : une connexion et une commande d'un pair static_psk.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. AdversaryMessageInjected(quic,release,s1) ; 6. RequestRejected(s1,protocol,none,unknown_message) ; 7. QuicConnectionClosed(s1,gateway,empty) ; 8. NegotiationPermitReleased(s1,closed) ; 9. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 10. ReleaseNoOp(p1,t1,configured_static,not_owner;q1) ; 11. ReleaseResponded(204,noop;q1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

### OBS-03

#### OBS-03-P01 : Aucun permis n'est acquis avant la validation de l'adresse par Retry.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11.
Contrat : §4.5.
Adversaire : ADV-NET. Obtient : rien : aucune clé, une ou plusieurs adresses réelles, ou des adresses falsifiées. Présente : des paquets initiaux sans suivre Retry.

```text
∀ s,i. NegotiationPermitAcquired(s)@i ⇒ ∃ a,j. QuicAddressValidated(a,s)@j ∧ j < i
```

- Portée : toutes connexions.
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-03-E01.
- Réfutation : Une source falsifiée occupe un permis.
- Mutation : Prendre le permis à la réception du premier paquet. Attendu : OBS-03-P01 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:274`, `crates/aether-key-negotiation/src/server.rs:301`). Une adresse non validée reçoit Retry et la boucle passe à la suivante.

#### OBS-03-P02 : TLS ne s'achève que sur une connexion qui tient un permis.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11.
Contrat : §13 étape 2.
Adversaire : ADV-NET. Obtient : rien : aucune clé, une ou plusieurs adresses réelles. Présente : des connexions au-delà du plafond.

```text
∀ s,f,d,i. ChannelAuthenticatedAtGateway(s,f,d)@i ⇒ ∃ j. NegotiationPermitAcquired(s)@j ∧ j < i ∧ ¬ (∃ r,k. NegotiationPermitReleased(s,r)@k ∧ k < i)
```

- Portée : toutes connexions ; avec P01, TLS suit Retry.
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-03-E01.
- Réfutation : Un échange TLS s'achève sans permis, ou après sa libération.
- Mutation : Accepter TLS avant de consulter le plafond. Attendu : OBS-03-P02 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:369`). La poignée de main TLS est attendue après l'acquisition du permis.

#### OBS-03-P03 : Au plus 128 connexions tiennent un permis en même temps.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11.
Contrat : §4.5.
Adversaire : ADV-NET, ADV-PEER. Obtient : rien : aucune clé, une ou plusieurs adresses réelles, ou ses propres clés. Présente : 129 connexions depuis au moins cinq adresses.

```text
∀ s,i. NegotiationPermitAcquired(s)@i ⇒ held_global(s) ≤ 128
```

- Portée : une gateway, un démarrage.
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-03-E01.
- Réfutation : Une 129e connexion acquiert un permis pendant que 128 sont tenus.
- Mutation : Ne pas décompter une connexion refusée après TLS. Attendu : OBS-03-P03 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/lib.rs:77`, `crates/aether-key-negotiation/src/server.rs:253`). Un sémaphore de MAX_ACTIVE_NEGOTIATIONS places.

#### OBS-03-P04 : Au plus 32 connexions d'une même source tiennent un permis en même temps.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11.
Contrat : §4.5.
Adversaire : ADV-NET. Obtient : un préfixe IPv6 /64 entier, aucune clé. Présente : des connexions gardées ouvertes, chacune d'une adresse différente du préfixe.

```text
∀ s,i. NegotiationPermitAcquired(s)@i ⇒ held_source(s) ≤ 32
```

- Portée : une source est une IPv4 ou un préfixe IPv6 /64 ; une IPv4 vue par une socket double pile compte comme IPv4.
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-03-E01.
- Réfutation : Une 33e connexion d'un même /64 acquiert un permis.
- Mutation : Compter par adresse IPv6 exacte. Attendu : OBS-03-P04 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/lib.rs:108`, `crates/aether-key-negotiation/src/rate_limit.rs:26`). SourceSlots compte par rate_bucket ; la place est rendue à la fin de la tâche.

#### OBS-03-P05 : Seules les 32 premières tentatives d'une source, par fenêtre de 60 secondes, peuvent obtenir un permis.

Natures : État, Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11, TIM-10.
Contrat : §4.5.
Adversaire : ADV-NET. Obtient : rien : aucune clé, une ou plusieurs adresses réelles. Présente : des connexions ouvertes puis abandonnées aussitôt.

```text
∀ s,i. NegotiationPermitAcquired(s)@i ⇒ rank_source(s,60) ≤ 32
```

- Portée : par source. Fenêtre fixe, ouverte par la première tentative comptée (R-05). Une tentative est une adresse validée par Retry (QuicAddressValidated) : elle compte avant les deux plafonds de simultanéité, donc même si elle est ensuite refusée (§13 étape 2, limites 2 à 4).
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)) ; HYP-15 (horloge monotone de la gateway, suspension comprise).
- Atteignabilité : OBS-03-E01.
- Réfutation : Une 33e tentative de la même source dans la même fenêtre obtient un permis.
- Mutation : Remettre le compteur à zéro à chaque fermeture. Attendu : OBS-03-P05 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/server.rs:286`, `crates/aether-key-negotiation/src/lib.rs:99`, `crates/aether-key-negotiation/src/rate_limit.rs:61`). Le compteur est pris avant les deux plafonds ; il s'ouvre à la première tentative et se rouvre après 60 secondes.

#### OBS-03-P06 : Seules les 8 premières connexions résolues vers un pair, par fenêtre de 60 secondes, peuvent obtenir un challenge, quels que soient leur adresse et leur certificat.

Natures : État, Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11, TIM-10.
Contrat : §4.5.
Adversaire : ADV-PEER, ADV-C-TLS. Obtient : ses propres clés, ou la clé TLS divulguée d'un client. Présente : des connexions depuis plusieurs adresses, avec ses deux certificats pendant un recouvrement.

```text
∀ g,s,h,b,p,i. ChallengeIssued(g,s,h,b,p)@i ⇒ rank_identity(s,60) ≤ 8
```

- Portée : par pair, générations active et suivante du certificat confondues. Fenêtre fixe, ouverte par la première tentative comptée (R-05). Une tentative est une empreinte résolue vers ce pair (TlsFingerprintResolved, §13 étape 2, limite 6) : elle compte avant le challenge, à l'instant de la résolution et non de l'émission.
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-01 (le canal TLS authentifie la clé présentée ; ne dit rien de sa résolution vers un pair) ; HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)) ; HYP-15 (horloge monotone de la gateway, suspension comprise).
- Atteignabilité : OBS-03-E01.
- Réfutation : La neuvième connexion résolue vers le même pair dans la même fenêtre reçoit un challenge, par une autre adresse ou un autre certificat admis.
- Mutation : Compter par empreinte de certificat au lieu du pair. Attendu : OBS-03-P06 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `0d737402` (`crates/aether-key-negotiation/src/lib.rs:116`, `crates/aether-key-negotiation/src/server.rs:397`). Le compteur est indexé par le pair que désigne l'empreinte admise ; les deux certificats d'un renouvellement partagent son budget.

#### OBS-03-P07 : Le permis est libéré au plus tard 90 secondes après la validation de l'adresse, quel que soit le progrès de la connexion.

Natures : Temps. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TIM-10.
Contrat : §4.5.
Adversaire : ADV-PEER, ADV-NET. Obtient : rien : aucune clé, une ou plusieurs adresses réelles, ou ses propres clés. Présente : des paquets ou des trames lentes, juste avant chaque délai d'inactivité.

```text
∀ a,s,v,o,i,h,k. QuicAddressValidated(a,s)@i ∧ NegotiationPermitAcquired(s)@h ∧ ClockRead(gateway,monotonic,v,o)@k ∧ τ(k) - τ(i) > 90 s ⇒ ∃ r,j. NegotiationPermitReleased(s,r)@j ∧ τ(j) - τ(i) ≤ 90 s
```

- Portée : une connexion ; départ à la validation de l'adresse, le plus tôt des départs possibles (Q-11) ; aucun énoncé sur l'instant exact de la fermeture vue du client.
- Trace nominale : Voir OBS-03-E02.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)) ; HYP-15 (horloge monotone de la gateway, suspension comprise).
- Atteignabilité : OBS-03-E02.
- Réfutation : Une connexion envoie une trame partielle toutes les 40 secondes et tient encore son permis après 90 secondes.
- Mutation : Réarmer l'échéance à chaque trame reçue. Attendu : OBS-03-P07 contredite ; OBS-03-E02 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/lib.rs:128`, `crates/aether-key-negotiation/src/server.rs:317`). La tâche entière, permis compris, est bornée par une seule minuterie armée à l'acceptation.

#### OBS-03-P08 : Une connexion fermée ne tient plus de permis quand une autre est admise.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TLA-11.
Contrat : §4.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : une confirmation sans handshake WireGuard, puis la fermeture de la connexion.

```text
∀ s,u,w,k,h,i,j. NegotiationPermitAcquired(s)@h ∧ QuicConnectionClosed(s,w,k)@i ∧ h < i ∧ NegotiationPermitAcquired(u)@j ∧ i < j ⇒ ∃ r,l. NegotiationPermitReleased(s,r)@l ∧ l < j
```

- Portée : deux connexions ; fermeture par l'un des bouts ou perte. Fermeture et libération sont une seule étape du modèle : aucune admission ne s'intercale entre elles quand la gateway est conforme, et un ordre où seule cette étape serait coupée en deux n'est pas un contre-exemple.
- Trace nominale : Voir OBS-03-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-03-E01.
- Réfutation : Un client ferme juste après sa confirmation ; la gateway garde le permis jusqu'à la fin de l'attente du handshake.
- Mutation : Ne libérer le permis qu'à l'échéance absolue. Attendu : OBS-03-P08 contredite ; OBS-03-E01 reste atteinte.
- Rust : examinée à `e53942de` (`crates/aether-key-negotiation/src/server.rs:750`, `crates/heliosd/src/key_negotiation/protocol.rs:667`). Le permis vit autant que la tâche de la connexion. La fermeture interrompt prepare et l'attente du handshake, défait le candidat, puis termine la tâche ; un handshake déjà prouvé va au bout de son commit (§11.5).

#### OBS-03-P09 : Sous la charge de référence, chaque client légitime achève TLS en moins de 10 secondes.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : EXP-11.
Contrat : §4.5.
Adversaire : ADV-NET. Obtient : une adresse réelle. Présente : 32 connexions tenues ouvertes.

```text
∀ a,s,i. legitimate(s) ∧ QuicAddressValidated(a,s)@i ⇒ ∃ f,j. ChannelAuthenticatedAtGateway(s,f,client)@j ∧ τ(j) - τ(i) ≤ 10 s
```

- Portée : charge de référence de §4.5 : dix postes derrière une même adresse, trois essais chacun ; puis la même charge avec une seconde adresse qui tient ses 32 places ; saturation par botnet hors contrat (§17.3).
- Trace nominale : Voir OBS-03-E03.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)) ; HYP-15 (horloge monotone de la gateway, suspension comprise) ; HC-07 (nombre de négociations légitimes par adresse sous le budget ; la valeur 8 de HC-07 est antérieure au contrat courant (32)).
- Atteignabilité : OBS-03-E03.
- Réfutation : Un poste légitime est refusé, ou dépasse le délai d'ouverture, sous la charge de référence.
- Mutation : Ramener le budget par source à 8, valeur antérieure au 24 décembre 2026. Attendu : OBS-03-P09 contredite ; OBS-03-E03 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-03-E01 : Trois connexions de deux sources et deux pairs, dont une ferme avant les suivantes.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TIM-10, TLA-11.
Contrat : §13 étape 2.
Adversaire : ADV-NET, ADV-PEER, ADV-C-TLS. Obtient : une adresse réelle, et une clé TLS pour les profils qui en ont une. Présente : des connexions sous les budgets.

```text
∃ a,a',s,s',s'',p,i,j,k,l,n,o,q. QuicAddressValidated(a,s)@i ∧ NegotiationPermitAcquired(s)@j ∧ ChannelAuthenticatedAtGateway(s,_,_)@k ∧ ChallengeIssued(_,s,_,_,p)@l ∧ QuicConnectionClosed(s,_,_)@n ∧ NegotiationPermitAcquired(s')@o ∧ QuicAddressValidated(a',s'')@q ∧ a ≠ a' ∧ i < j ∧ j < k ∧ k < l ∧ l < n ∧ n < o
```

- Portée : deux sources, deux pairs.
- Trace nominale : 1. QuicAddressValidated(a1,s1) tau=0 ; 2. NegotiationPermitAcquired(s1) tau=0 ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 4. TlsFingerprintResolved(s1,f1,p1) tau=0 ; 5. ChallengeIssued(g1,s1,c1,b1,p1) tau=1 ; 6. QuicConnectionClosed(s1,gateway,idle) tau=40 ; 7. NegotiationPermitReleased(s1,closed) tau=40 ; 8. QuicAddressValidated(a1,s2) tau=41 ; 9. NegotiationPermitAcquired(s2) tau=41 ; 10. ChannelAuthenticatedAtGateway(s2,f1,client) tau=41 ; 11. TlsFingerprintResolved(s2,f1,p1) tau=41 ; 12. ChallengeIssued(g1,s2,c2,b1,p1) tau=42 ; 13. QuicAddressValidated(a2,s3) tau=43 ; 14. NegotiationPermitAcquired(s3) tau=43 ; 15. ChannelAuthenticatedAtGateway(s3,f2,client) tau=43 ; 16. TlsFingerprintResolved(s3,f2,p2) tau=43 ; 17. ChallengeIssued(g1,s3,c3,b1,p2) tau=44 ; 18. QuicConnectionClosed(s2,gateway,negotiation_committed) tau=45 ; 19. NegotiationPermitReleased(s2,finished) tau=45 ; 20. QuicConnectionClosed(s3,gateway,negotiation_committed) tau=46 ; 21. NegotiationPermitReleased(s3,finished) tau=46
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-03-E02 : Une connexion progresse par trames partielles et perd son permis à 90 secondes.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : TIM-10.
Contrat : §4.5.
Adversaire : ADV-PEER, ADV-NET. Obtient : une adresse réelle, une clé TLS pour le pair admis. Présente : des trames partielles.

```text
∃ a,s,r,i,h,j,k,l. QuicAddressValidated(a,s)@i ∧ NegotiationPermitAcquired(s)@h ∧ AdversaryMessageInjected(quic,partial_frame,s)@l ∧ NegotiationPermitReleased(s,r)@j ∧ ClockRead(gateway,monotonic,_,_)@k ∧ l < j ∧ τ(j) - τ(i) = 90 s ∧ j < k
```

- Portée : une connexion.
- Trace nominale : 1. QuicAddressValidated(a1,s1) tau=0 ; 2. NegotiationPermitAcquired(s1) tau=0 ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 4. TlsFingerprintResolved(s1,f1,p1) tau=0 ; 5. ChallengeIssued(g1,s1,c1,b1,p1) tau=1 ; 6. AdversaryMessageInjected(quic,partial_frame,s1) tau=40 ; 7. AdversaryMessageInjected(quic,partial_frame,s1) tau=80 ; 8. TimerExpired(absolute_lifetime,gateway,s1) tau=90 ; 9. QuicConnectionClosed(s1,gateway,absolute_lifetime) tau=90 ; 10. NegotiationPermitReleased(s1,deadline) tau=90 ; 11. ClockRead(gateway,monotonic,100,admission) tau=100
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-03-E03 : Trois postes légitimes derrière une même adresse achèvent TLS.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : EXP-11.
Contrat : §4.5.
Adversaire : ADV-NET. Obtient : une adresse réelle. Présente : des connexions concurrentes.

```text
∃ a,s,s',i,j,k. legitimate(s) ∧ QuicAddressValidated(a,s)@i ∧ legitimate(s') ∧ QuicAddressValidated(a,s')@j ∧ s ≠ s' ∧ ChannelAuthenticatedAtGateway(s,_,client)@k ∧ i < k
```

- Portée : un NAT, trois postes.
- Trace nominale : 1. QuicAddressValidated(a1,s1) tau=0 ; 2. NegotiationPermitAcquired(s1) tau=0 ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 4. TlsFingerprintResolved(s1,f1,p1) tau=0 ; 5. QuicAddressValidated(a1,s2) tau=1 ; 6. NegotiationPermitAcquired(s2) tau=1 ; 7. ChannelAuthenticatedAtGateway(s2,f2,client) tau=1 ; 8. TlsFingerprintResolved(s2,f2,p2) tau=1 ; 9. QuicAddressValidated(a1,s3) tau=2 ; 10. NegotiationPermitAcquired(s3) tau=2 ; 11. ChannelAuthenticatedAtGateway(s3,f3,client) tau=2 ; 12. TlsFingerprintResolved(s3,f3,p3) tau=2
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

### OBS-04

#### OBS-04-P01 : Une trame n'est allouée que si sa longueur annoncée est entre 1 et 65536 octets.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-05.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : un en-tête de longueur quelconque.

```text
∀ n ∈ u32. (trame_admise(n) ⇔ 1 ≤ n ∧ n ≤ 65536) ∧ (allocation(n) > 0 ⇒ trame_admise(n))
```

- Portée : toute longueur annoncée, dans les deux sens.
- Trace nominale : Voir OBS-04-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-04-E01.
- Réfutation : Une longueur nulle ou de 65537 est allouée.
- Mutation : Allouer avant de comparer la longueur à la borne. Attendu : OBS-04-P01 contredite ; OBS-04-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/framing.rs:90`, `crates/aether-key-negotiation/src/framing.rs:93`). La borne est comparée avant l'allocation du tampon.

#### OBS-04-P02 : Un corps de release de plus de 32768 octets est refusé avant désérialisation.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-05.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : un corps de taille quelconque par son tunnel.

```text
∀ n ∈ ℕ. n > 32768 ⇒ statut(n) = 413 ∧ ¬ désérialisé(n)
```

- Portée : tout corps reçu sur la route du release.
- Trace nominale : Voir OBS-04-E01.
- Hypothèses : HYP-08 (le tunnel authentifie la clé WireGuard de la source ; la résolution de la VIP vers un pair relève du déploiement (MEN-27)).
- Atteignabilité : OBS-04-E01.
- Réfutation : Un corps de 32769 octets est lu par le décodeur JSON.
- Mutation : Contrôler la taille après la désérialisation. Attendu : OBS-04-P02 contredite ; OBS-04-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/helios-api/src/key_negotiation.rs:51`, `crates/helios-api/src/key_negotiation.rs:204`). Borne posée par la route, puis reprise par le gestionnaire.

#### OBS-04-P03 : La configuration du transport annonce un flux bidirectionnel, aucun flux unidirectionnel, des fenêtres de 196620 octets et des datagrammes de 1200 octets.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-05.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : des ouvertures de flux et des données non lues.

```text
flux_bidi_client = 1 ∧ ∀ b ∈ {gateway, client}. flux_uni(b) = 0 ∧ fenetre_flux(b) = 196620 ∧ fenetre_connexion(b) = 196620 ∧ datagramme(b) = 1200 ∧ ¬ decouverte_mtu(b)
```

- Portée : les deux bouts ; reprise TLS et 0-RTT : IDE-01.
- Trace nominale : Voir OBS-04-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-04-E01.
- Réfutation : Une valeur par défaut de la bibliothèque remplace une limite du contrat.
- Mutation : Retirer l'appel qui fixe le nombre de flux unidirectionnels. Attendu : OBS-04-P03 contredite ; OBS-04-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether-key-negotiation/src/endpoint.rs:63`, `crates/aether-key-negotiation/src/endpoint.rs:355`, `crates/aether-key-negotiation/src/endpoint.rs:67`). Une configuration commune aux deux bouts, complétée côté gateway.

#### OBS-04-P04 : L'ouverture d'un flux supplémentaire ferme la connexion et n'apporte aucune requête.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : EXP-07.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : une trame de flux au-delà de la limite.

```text
∀ s,i. AdversaryMessageInjected(quic,extra_stream,s)@i ⇒ (∃ k,j. QuicConnectionClosed(s,gateway,k)@j ∧ i < j) ∧ ¬ (∃ t,n. RequestReceived(s,t;_)@n ∧ i < n)
```

- Portée : second flux bidirectionnel, ou premier flux unidirectionnel, ouvert par un client qui ignore la limite annoncée ; une pile conforme n'ouvre pas ce flux et l'essai doit donc la contourner.
- Trace nominale : Voir OBS-04-E02.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-04-E02.
- Réfutation : Le flux supplémentaire reste ouvert, ou ses données sont lues.
- Mutation : Porter à 2 le nombre de flux bidirectionnels annoncé. Attendu : OBS-04-P04 contredite ; OBS-04-E02 reste atteinte.
- Rust : non_examinée. Sans objet : comportement de la pile QUIC.

#### OBS-04-P05 : Le plus grand message valide tient dans sa borne, et les trames d'une négociation tiennent dans la fenêtre.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-05.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : ses messages valides les plus longs.

```text
∀ m ∈ messages valides. (trame(m) ⇒ taille(m) ≤ 65536) ∧ (corps_release(m) ⇒ taille(m) ≤ 32768) ∧ ∀ b ∈ {gateway, client}. somme des trames reçues par b dans une négociation ≤ 196620
```

- Portée : messages de §7 dans les deux sens, noms de certificat à 255 octets, server_name à 253 octets, octets à 255 dans les tableaux JSON.
- Trace nominale : Voir OBS-04-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-04-E01.
- Réfutation : Un message valide dépasse sa borne et est refusé.
- Mutation : Ramener la borne de trame à 16384 octets. Attendu : OBS-04-P05 contredite ; OBS-04-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether/src/key_negotiation/tests.rs:588`). Un test mesure la requête ml_kem.

#### OBS-04-P06 : Le pire message valide est livré et traité avec des datagrammes de 1200 octets au plus.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : EXP-07, EXP-11.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis). Présente : sa plus grande requête valide.

```text
∀ s,f,i. worst_case(s) ∧ ChannelAuthenticatedAtGateway(s,f,client)@i ⇒ largest_datagram(s) ≤ 1200 ∧ (∃ t,j,n. RequestReceived(s,t;_)@j ∧ ResponseSent(s,t)@n ∧ i < j ∧ j < n)
```

- Portée : requête et réponse ml_kem de taille maximale, IPv4 et IPv6, chemin à MTU 1280, sans perte puis avec pertes et réordonnancement.
- Trace nominale : Voir OBS-04-E01.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-04-E01.
- Réfutation : Un datagramme de plus de 1200 octets, ou une négociation qui n'aboutit pas à la réponse.
- Mutation : Réactiver la découverte de MTU sur un chemin étroit. Attendu : OBS-04-P06 contredite ; OBS-04-E01 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-04-E01 : Une négociation dont la requête et la réponse ont la taille maximale aboutit au commit.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : EXP-07, EXP-11, RUST-05.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : des messages valides de taille maximale.

```text
∃ s,p,t,c,n,i,j,k,l. worst_case(s) ∧ ChannelAuthenticatedAtGateway(s,_,client)@i ∧ RequestReceived(s,t;_)@j ∧ ResponseSent(s,t)@k ∧ CommitSigned(p,t,c,n,m;_)@l ∧ i < j ∧ j < k ∧ k < l
```

- Portée : une connexion ; m, libre, est le mode de la trace.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestReceived(s1,t1;r1) ; 7. ResponseSent(s1,t1) ; 8. ConfirmationReceived(s1,t1) ; 9. CommitSigned(p1,t1,c1,7,ml_kem;g1) ; 10. QuicConnectionClosed(s1,gateway,negotiation_committed) ; 11. NegotiationPermitReleased(s1,finished)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-04-E02 : Un flux supplémentaire est ouvert, la gateway ferme.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : EXP-07.
Contrat : §4.1.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : un second flux.

```text
∃ s,k,i,j. AdversaryMessageInjected(quic,extra_stream,s)@i ∧ QuicConnectionClosed(s,gateway,k)@j ∧ i < j
```

- Portée : une connexion.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. AdversaryMessageInjected(quic,extra_stream,s1) ; 7. QuicConnectionClosed(s1,gateway,stream_limit) ; 8. NegotiationPermitReleased(s1,error)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

### OBS-05

#### OBS-05-P01 : Aucun secret du tableau de §16 n'apparaît dans une ligne de journal, un message d'erreur, une sortie Debug ou un tampon JSON de diagnostic.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : RUST-06.
Contrat : §16.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : lecture du journal.

```text
∀ k ∈ secrets de §16. ∀ x ∈ lignes de journal ∪ messages d'erreur ∪ sorties Debug ∪ tampons JSON. ¬ contient(x, k)
```

- Portée : gateway et Orion, tous niveaux de journal ; le PSK statique et les clés privées compris ; les fichiers de configuration protégés relèvent de P04.
- Trace nominale : Voir OBS-05-E01.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E01.
- Réfutation : Une erreur de décodage recopie la valeur refusée, qui contient un secret.
- Mutation : Dériver Debug sur un type qui porte un secret. Attendu : OBS-05-P01 contredite ; OBS-05-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether/src/secret.rs:125`, `crates/helios-api/src/key_negotiation.rs:210`). Le type des secrets masque sa valeur ; les erreurs de décodage sont réécrites sans la valeur.

#### OBS-05-P02 : Chaque copie d'un secret du tableau de §16 est tenue dans un conteneur à effacement et effacée au moment indiqué.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : RUST-06.
Contrat : §16.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : lecture de la mémoire.

```text
∀ k ∈ secrets de §16. ∀ x ∈ copies de k dans le code. conteneur_effaçant(x) ∧ effacée(x) au plus tard à l'instant de la ligne de k
```

- Portée : code de la gateway et d'Orion ; copies internes à AWS-LC, à l'allocateur et au noyau : garanties de ces dépendances, à citer par RUST-06, ou écart nommé.
- Trace nominale : Voir OBS-05-E01.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E01.
- Réfutation : Une copie d'un secret dans une chaîne ordinaire, libérée sans effacement.
- Mutation : Dériver Clone sur un type qui porte un secret. Attendu : OBS-05-P02 contredite ; OBS-05-E01 reste atteinte.
- Rust : examinée à `4e66feec` (`crates/aether/src/secret.rs:115`, `crates/aether/src/secret.rs:75`). Le type des secrets efface à la destruction et n'est pas copiable implicitement.

#### OBS-05-P03 : Après l'effacement d'un secret, une image de la mémoire de la gateway ne le contient plus.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : EXP-08.
Contrat : §16.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : lecture de la mémoire.

```text
∀ k,t,n,w,i,j. GatewaySecretZeroized(k,t)@i ∧ SecretDisclosed(k,gateway,t,memory,n,w)@j ⇒ j < i
```

- Portée : secrets de session de la gateway ; t désigne la transaction du secret ; image du processus prise après l'événement, fichier d'échange compris ; aucune déduction sur les secrets non cherchés.
- Trace nominale : Voir OBS-05-E01.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E01.
- Réfutation : L'image prise après l'effacement contient encore les octets du secret.
- Mutation : Remplacer un conteneur à effacement par un tampon ordinaire dans le binaire d'essai. Attendu : OBS-05-P03 contredite ; OBS-05-E01 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-05-P04 : Les deux clés privées de négociation de la gateway ne sont écrites sur disque que scellées au TPM.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : RUST-06.
Contrat : §15.4.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : lecture du disque.

```text
∀ k ∈ {clé privée TLS gateway, clé privée ML-DSA-87 gateway}. ∀ x ∈ écritures sur disque de k. scellée_tpm(x)
```

- Portée : clés privées de négociation de la gateway ; le PSK statique et la clé WireGuard de la configuration ne sont pas couverts par la phrase citée ; les clés du client sont en P07.
- Trace nominale : Voir OBS-05-E02.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E02.
- Réfutation : Une clé privée passe par un fichier temporaire en clair.
- Mutation : Écrire l'identité avant de la sceller. Attendu : OBS-05-P04 contredite ; OBS-05-E02 reste atteinte.
- Rust : non_examinée. Non examinée par ce lot.

#### OBS-05-P05 : Chaque opération ML-KEM et ML-DSA n'est appelée que sur une entrée qui a passé le contrôle prescrit par FIPS 203 ou FIPS 204.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-07.
Contrat : §4.2.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : des clés et ciphertexts de la bonne longueur, non canoniques.

```text
∀ o ∈ {Encaps, Decaps, Verify}. ∀ x ∈ entrées de o. appel(o, x) ⇒ contrôle_FIPS(o, x) réussi avant l'appel, par le code ou par la bibliothèque, avec la source qui l'établit ; sinon refus rejected
```

- Portée : clé d'encapsulation, clé de décapsulation, ciphertext, clé publique et signature ML-DSA-87, des deux côtés ; en static_psk, seules les vérifications ML-DSA existent ; l'effet du refus de la clé d'encapsulation est énoncé par FRA-03-P09.
- Trace nominale : Voir OBS-05-E03, OBS-05-E04.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-05-E03, OBS-05-E04.
- Réfutation : Une clé d'encapsulation de 1568 octets hors du modulus est acceptée.
- Mutation : Remplacer le contrôle par une comparaison de longueur. Attendu : OBS-05-P05 contredite ; OBS-05-E03 reste atteinte.
- Rust : non_examinée. Non examinée par ce lot.

#### OBS-05-P06 : Une copie du disque de la gateway, lue ailleurs, ne donne aucune clé privée de négociation.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : EXP-08.
Contrat : §20.2.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : copie du disque.

```text
∀ k,g,n,w,i. SecretDisclosed(k,gateway,g,storage,n,w)@i ⇒ ¬ sealed_key(k)
```

- Portée : copie complète du stockage de la gateway montée sur une autre machine, sans le TPM d'origine ; le poste client est en P08.
- Trace nominale : Voir OBS-05-E01.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E01.
- Réfutation : La clé privée ML-DSA-87 est lisible ou descellable hors de la machine.
- Mutation : Sceller sans liaison au TPM dans le binaire d'essai. Attendu : OBS-05-P06 contredite ; OBS-05-E01 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-05-P07 : Les trois clés privées d'un poste client Windows ne sont écrites sur disque que protégées par DPAPI.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : RUST-06.
Contrat : §20.2.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : lecture du disque.

```text
∀ k ∈ {clé privée WireGuard, clé privée TLS, clé privée ML-DSA-87} du client. ∀ x ∈ écritures sur disque de k. protégée_dpapi(x)
```

- Portée : poste Windows, où §17.1 nomme DPAPI contre le vol du fichier d'identité ; le contrat ne nomme pas, dans les phrases lues, la protection d'un poste d'un autre système : hors de cet énoncé.
- Trace nominale : Voir OBS-05-E02.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E02.
- Réfutation : Une clé privée cliente est écrite en clair dans le profil.
- Mutation : Écrire le profil avant l'appel à DPAPI. Attendu : OBS-05-P07 contredite ; OBS-05-E02 reste atteinte.
- Rust : non_examinée. Non examinée par ce lot.

#### OBS-05-P08 : Une copie du disque d'un poste client Windows, lue ailleurs, ne donne aucune de ses trois clés privées.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : EXP-08.
Contrat : §17.1.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : copie du disque.

```text
∀ k,g,n,w,i. SecretDisclosed(k,client,g,storage,n,w)@i ⇒ ¬ dpapi_key(k)
```

- Portée : copie complète du profil et du stockage du poste, lue sur une autre machine et sous un autre compte ; aucune revendication si le compte Windows est ouvert.
- Trace nominale : Voir OBS-05-E01.
- Hypothèses : HYP-11 (protection de l'état local par l'OS ; un résultat cite le profil qui la fait tomber).
- Atteignabilité : OBS-05-E01.
- Réfutation : La clé privée ML-DSA-87 du client est lisible hors de son compte.
- Mutation : Écrire le profil sans protection dans le binaire d'essai. Attendu : OBS-05-P08 contredite ; OBS-05-E01 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-05-P09 : Une connexion de négociation n'aboutit par aucune autre interface que les WAN et wg_iface.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27. Lots porteurs : EXP-09.
Contrat : §7.6.
Adversaire : ADV-NET. Obtient : une adresse sur chaque réseau que la gateway touche, aucune clé. Présente : des paquets initiaux QUIC par chaque interface.

```text
∀ a,s,i. QuicAddressValidated(a,s)@i ⇒ allowed_iface(iface(s))
```

- Portée : gateway Linux, chaque interface du système hors boucle locale, IPv4 et IPv6 séparément (IFC-07.c5) ; iface(s) est l'interface d'arrivée relevée par le banc, non par la gateway ; l'essai relève aussi l'absence de toute réponse, Retry compris.
- Trace nominale : Voir OBS-05-E05.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-05-E05.
- Réfutation : Une sonde arrivée par une interface de réseau local reçoit une réponse de la gateway.
- Mutation : Ouvrir le port sans condition d'interface dans le jeu de règles d'essai. Attendu : OBS-05-P09 contredite ; OBS-05-E05 reste atteinte.
- Rust : non_examinée. Sans objet : mesure. La construction du jeu de règles est du code, non lu par ce lot.

#### OBS-05-P10 : Une sonde QUIC conforme obtient la validation de son adresse par chaque WAN et par wg_iface.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27. Lots porteurs : EXP-09.
Contrat : §7.6.
Adversaire : ADV-NET. Obtient : une adresse sur chaque réseau que la gateway touche, aucune clé. Présente : une sonde conforme par interface autorisée.

```text
∀ s,i. AdversaryMessageInjected(quic,initial,s)@i ∧ allowed_iface(iface(s)) ⇒ ∃ a,j. QuicAddressValidated(a,s)@j ∧ i < j
```

- Portée : une sonde à la fois, sous les budgets d'OBS-03, réseau sans perte, client qui suit Retry ; chaque interface WAN résolue et wg_iface, IPv4 et IPv6 séparément.
- Trace nominale : Voir OBS-05-E05.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-05-E05.
- Réfutation : Une sonde par wg_iface reste sans réponse : le renouvellement dans le tunnel est impossible.
- Mutation : Retirer wg_iface de la règle du port dans le jeu de règles d'essai. Attendu : OBS-05-P10 contredite ; OBS-05-E05 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-05-P11 : Une commande reçue avec la VIP d'un pair a été émise par la clé WireGuard de ce pair.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-20. Lots porteurs : EXP-09.
Contrat : §8.
Adversaire : ADV-PEER. Obtient : ses propres clés et ses propres connexions (pair admis) ; la VIP d'un autre pair. Présente : un release dont l'adresse source est cette VIP, par son tunnel puis par le WAN.

```text
∀ v,x,g,t,q,i. ReleaseReceivedByGateway(v,x,g,t;q)@i ⇒ sender_key(q) = vip_key(v)
```

- Portée : gateway Linux ; commandes envoyées par deux pairs dans leur tunnel et par un poste du WAN, IPv4 et IPv6 séparément ; sender_key(q) est connue du banc, qui a émis la commande ; HYP-08 n'est pas supposée, puisque la mesure porte sur elle.
- Trace nominale : Voir OBS-05-E06.
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Atteignabilité : OBS-05-E06.
- Réfutation : Un pair émet dans son tunnel un paquet dont la source est la VIP d'un autre pair, et l'API le reçoit.
- Mutation : Donner à un pair, dans la configuration d'essai, des AllowedIPs qui contiennent la VIP d'un autre. Attendu : OBS-05-P11 contredite ; OBS-05-E06 reste atteinte.
- Rust : non_examinée. Sans objet : mesure.

#### OBS-05-E01 : Le slot précédent est lisible en mémoire avant le commit, effacé après ; les disques de la gateway et du poste sont lus.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : EXP-08, RUST-06.
Contrat : §16.
Adversaire : ADV-NET, ADV-PEER. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : instruments du banc.

```text
∃ k,t,k',k'',i,j,l,o. SecretDisclosed(k,gateway,t,memory,_,_)@i ∧ GatewaySecretZeroized(k,t)@j ∧ i < j ∧ SecretDisclosed(k',gateway,_,storage,_,_)@l ∧ ¬ sealed_key(k') ∧ SecretDisclosed(k'',client,_,storage,_,_)@o ∧ ¬ dpapi_key(k'')
```

- Portée : une transaction.
- Trace nominale : 1. CommitSigned(p1,t1,c1,7,ml_kem;g1) ; 2. SecretDisclosed(previous_psk,gateway,t1,memory,1,during) ; 3. GatewaySecretZeroized(previous_psk,t1) ; 4. SecretDisclosed(static_psk,gateway,g1,storage,2,after) ; 5. SecretDisclosed(client_certificate,client,g1,storage,3,after)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-05-E02 : La gateway crée et écrit ses deux clés privées ; un poste client crée et écrit les siennes.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-24. Lots porteurs : RUST-06.
Contrat : §15.4.
Adversaire : ADV-NET. Obtient : sans objet dans le noyau : voir le profil revendiqué hors noyau (réserve N-3 de B12). Présente : sans objet : lecture des disques.

```text
∃ x,y,g,e,n,p,u,w,d,i,j. GatewayBootstrapRequestProduced(x,y,g)@i ∧ EnrollmentRequestCreated(e,n,p,u,w,d)@j ∧ honnete(p)
```

- Portée : init-key-negotiation scelle les clés, puis produit la demande : l'écriture précède l'événement ; côté client, la création des clés dans le stockage protégé précède la demande d'enrôlement ; aucun événement du référentiel ne porte l'écriture elle-même.
- Trace nominale : 1. GatewayBootstrapRequestProduced(gtls,gpq,G1) ; 2. EnrollmentRequestCreated(e1,n1,K1,tls1,pq1,poste1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-05-E03 : Une négociation ml_kem vérifie une signature ML-DSA-87, encapsule et décapsule.

Natures : Atteignabilité. Modes : ml_kem. Menaces : MEN-23. Lots porteurs : RUST-07.
Contrat : §13 étapes 4 à 7.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : une requête valide.

```text
∃ g,p,s,c,t,k,i,j,l. honnete(p) ∧ RequestAccepted(g,p,s,c,t,ml_kem;_,_,_)@i ∧ CandidateDerivedAtGateway(t,ml_kem,k)@j ∧ CandidateDerivedAtOrion(t,ml_kem,k)@l ∧ i < j ∧ j < l
```

- Portée : les trois opérations ont lieu : vérification ML-DSA avant RequestAccepted, encapsulation avant CandidateDerivedAtGateway, décapsulation avant CandidateDerivedAtOrion.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestSent(s1,t1;c1,G1,1000,ml_kem,r1) ; 7. RequestAccepted(g1,p1,s1,c1,t1,ml_kem;G1,1000,r1) ; 8. CandidateDerivedAtGateway(t1,ml_kem,k1) ; 9. CandidateDerivedAtOrion(t1,ml_kem,k1) ; 10. CommitSigned(p1,t1,c1,7,ml_kem;g1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-05-E04 : Une négociation static_psk vérifie des signatures ML-DSA-87.

Natures : Atteignabilité. Modes : static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-23. Lots porteurs : RUST-07.
Contrat : §13 étape 4.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : une requête valide.

```text
∃ g,p,s,c,t,n,i,j. RequestAccepted(g,p,s,c,t,static_psk;_,_,_)@i ∧ CommitSigned(p,t,c,n,static_psk;g)@j ∧ i < j
```

- Portée : aucune opération ML-KEM dans ce mode ; signatures de la requête, puis de la confirmation avant le commit.
- Trace nominale : 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestSent(s1,t1;c1,G1,1000,static_psk,r1) ; 7. RequestAccepted(g1,p1,s1,c1,t1,static_psk;G1,1000,r1) ; 8. CommitSigned(p1,t1,c1,7,static_psk;g1)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-05-E05 : Une sonde aboutit par un WAN, une autre par wg_iface ; une troisième, par le réseau local, reste sans réponse.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27. Lots porteurs : EXP-09.
Contrat : §7.6.
Adversaire : ADV-NET. Obtient : une adresse sur chaque réseau que la gateway touche, aucune clé. Présente : une sonde par interface.

```text
∃ s,s',s'',a,a',i,j,k,l,n. AdversaryMessageInjected(quic,initial,s)@i ∧ QuicAddressValidated(a,s)@j ∧ allowed_iface(iface(s)) ∧ AdversaryMessageInjected(quic,initial,s')@k ∧ QuicAddressValidated(a',s')@l ∧ allowed_iface(iface(s')) ∧ iface(s) ≠ iface(s') ∧ AdversaryMessageInjected(quic,initial,s'')@n ∧ ¬ allowed_iface(iface(s''))
```

- Portée : trois sondes, une par interface.
- Trace nominale : 1. AdversaryMessageInjected(quic,initial,s1) ; 2. QuicAddressValidated(a1,s1) ; 3. AdversaryMessageInjected(quic,initial,s2) ; 4. QuicAddressValidated(v1,s2) ; 5. AdversaryMessageInjected(quic,initial,s3)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.

#### OBS-05-E06 : Deux pairs envoient chacun une commande par leur tunnel ; chacune arrive avec la VIP de son émetteur.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27. Lots porteurs : EXP-09.
Contrat : §7.5.
Adversaire : ADV-PEER. Obtient : ses propres clés. Présente : une commande par son tunnel.

```text
∃ v,v',g,x,x',t,t',q,q',i,j. ReleaseReceivedByGateway(v,x,g,t;q)@i ∧ ReleaseReceivedByGateway(v',x',g,t';q')@j ∧ v ≠ v' ∧ sender_key(q) = x ∧ sender_key(q') = x'
```

- Portée : deux pairs.
- Trace nominale : 1. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 2. ReleaseReceivedByGateway(v2,K2,G1,t2;q2)
- Hypothèses : HYP-07 (adversaire actif : injecte, retarde, rejoue, ouvre des connexions (profils cités par la fiche)).
- Rust : non_examinée. Sans objet : atteignabilité de modèle ou de mesure.
<!-- END:proprietes -->

## Traces par profil d'adversaire

<!-- BEGIN:profils -->
| Trace | Profils | Propriétés visées | Résumé | Événements |
| --- | --- | --- | --- | --- |
| PT-OBS-01 | ADV-PEER | OBS-01-P01, OBS-01-P02, OBS-01-P08, OBS-01-P09 | Le pair admis provoque deux refus jumeaux. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestReceived(s1,t1;r1) ; 7. RequestRejected(s1,signature,rejected,bad_signature) ; 8. QuicConnectionClosed(s1,gateway,negotiation_rejected) ; 9. NegotiationPermitReleased(s1,closed) ; 10. QuicAddressValidated(a1,s2) ; 11. NegotiationPermitAcquired(s2) ; 12. ChannelAuthenticatedAtGateway(s2,f1,client) ; 13. TlsFingerprintResolved(s2,f1,p1) ; 14. ChallengeIssued(g1,s2,c2,b1,p1) ; 15. RequestReceived(s2,t2;r2) ; 16. RequestRejected(s2,floor,rejected,below_floor) ; 17. QuicConnectionClosed(s2,gateway,negotiation_rejected) ; 18. NegotiationPermitReleased(s2,closed) |
| PT-OBS-02 | ADV-REQ | OBS-01-P01, OBS-01-P04 | Deux certificats non admis, deux fermetures sans trame. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f8,client) ; 4. TlsFingerprintResolved(s1,f8,none) ; 5. RequestRejected(s1,peer,none,unknown_fingerprint) ; 6. QuicConnectionClosed(s1,gateway,rejected_no_frame) ; 7. NegotiationPermitReleased(s1,closed) ; 8. QuicAddressValidated(a1,s2) ; 9. NegotiationPermitAcquired(s2) ; 10. ChannelAuthenticatedAtGateway(s2,f9,client) ; 11. TlsFingerprintResolved(s2,f9,none) ; 12. RequestRejected(s2,peer,none,revoked_peer) ; 13. QuicConnectionClosed(s2,gateway,rejected_no_frame) ; 14. NegotiationPermitReleased(s2,closed) |
| PT-OBS-03 | ADV-NET | OBS-01-P03 | Le WAN anonyme ouvre une connexion sans certificat, un pair admis est refusé ailleurs. | 1. AdversaryMessageInjected(quic,initial,s9) ; 2. QuicAddressValidated(a9,s9) ; 3. NegotiationPermitAcquired(s9) ; 4. QuicConnectionClosed(s9,gateway,tls_alert) ; 5. NegotiationPermitReleased(s9,closed) ; 6. QuicAddressValidated(a1,s1) ; 7. NegotiationPermitAcquired(s1) ; 8. ChannelAuthenticatedAtGateway(s1,f1,client) ; 9. TlsFingerprintResolved(s1,f1,p1) ; 10. ChallengeIssued(g1,s1,c1,b1,p1) ; 11. RequestReceived(s1,t1;r1) ; 12. RequestRejected(s1,signature,rejected,bad_signature) ; 13. QuicConnectionClosed(s1,gateway,negotiation_rejected) ; 14. NegotiationPermitReleased(s1,closed) ; 15. QuicAddressValidated(a1,s2) ; 16. NegotiationPermitAcquired(s2) ; 17. ChannelAuthenticatedAtGateway(s2,f1,client) ; 18. TlsFingerprintResolved(s2,f1,p1) ; 19. ChallengeIssued(g1,s2,c2,b1,p1) ; 20. RequestReceived(s2,t2;r2) ; 21. RequestRejected(s2,floor,rejected,below_floor) ; 22. QuicConnectionClosed(s2,gateway,negotiation_rejected) ; 23. NegotiationPermitReleased(s2,closed) |
| PT-OBS-04 | ADV-PEER | OBS-01-P05 | Le pair admis nomme un autre pair, puis une clé inconnue. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestReceived(s1,t1;r1) ; 7. RequestRejected(s1,wireguard_key,rejected,foreign_key) ; 8. QuicConnectionClosed(s1,gateway,negotiation_rejected) ; 9. NegotiationPermitReleased(s1,closed) ; 10. QuicAddressValidated(a1,s2) ; 11. NegotiationPermitAcquired(s2) ; 12. ChannelAuthenticatedAtGateway(s2,f1,client) ; 13. TlsFingerprintResolved(s2,f1,p1) ; 14. ChallengeIssued(g1,s2,c2,b1,p1) ; 15. RequestReceived(s2,t2;r2) ; 16. RequestRejected(s2,wireguard_key,rejected,foreign_key) ; 17. QuicConnectionClosed(s2,gateway,negotiation_rejected) ; 18. NegotiationPermitReleased(s2,closed) |
| PT-OBS-05 | ADV-PEER | OBS-01-P06 | Le pair admis nomme un autre pair dans un release. | 1. ReleaseReceivedByGateway(v1,K2,G1,t2;q1) ; 2. ReleaseResponded(403,refused;q1) |
| PT-OBS-06 | ADV-HNDL, ADV-G-TLS | OBS-01-P07 | L'observateur essaie ses tests sur quatre requêtes en clair. | 1. StaticPskConfigured(K1,q1) ; 2. QuicAddressValidated(a1,s1) ; 3. NegotiationPermitAcquired(s1) ; 4. ChannelAuthenticatedAtGateway(s1,f1,client) ; 5. TlsFingerprintResolved(s1,f1,p1) ; 6. ChallengeIssued(g1,s1,c1,b1,p1) ; 7. RequestSent(s1,t1;c1,G1,1000,static_psk,r1) ; 8. QuicConnectionClosed(s1,gateway,closed) ; 9. NegotiationPermitReleased(s1,closed) ; 10. QuicAddressValidated(a1,s2) ; 11. NegotiationPermitAcquired(s2) ; 12. ChannelAuthenticatedAtGateway(s2,f1,client) ; 13. TlsFingerprintResolved(s2,f1,p1) ; 14. ChallengeIssued(g1,s2,c2,b1,p1) ; 15. RequestSent(s2,t2;c2,G1,2000,static_psk,r2) ; 16. QuicConnectionClosed(s2,gateway,closed) ; 17. NegotiationPermitReleased(s2,closed) ; 18. QuicAddressValidated(a1,s3) ; 19. NegotiationPermitAcquired(s3) ; 20. ChannelAuthenticatedAtGateway(s3,f1,client) ; 21. TlsFingerprintResolved(s3,f1,p1) ; 22. ChallengeIssued(g1,s3,c3,b1,p1) ; 23. RequestSent(s3,t3;c3,G1,3000,static_psk,r3) ; 24. QuicConnectionClosed(s3,gateway,closed) ; 25. NegotiationPermitReleased(s3,closed) ; 26. StaticPskConfigured(K1,q2) ; 27. QuicAddressValidated(a1,s4) ; 28. NegotiationPermitAcquired(s4) ; 29. ChannelAuthenticatedAtGateway(s4,f1,client) ; 30. TlsFingerprintResolved(s4,f1,p1) ; 31. ChallengeIssued(g1,s4,c4,b1,p1) ; 32. RequestSent(s4,t4;c4,G1,4000,static_psk,r4) |
| PT-OBS-07 | ADV-PEER | OBS-02-P01, OBS-02-P02, OBS-02-P03, OBS-02-P04 | Le pair admis envoie deux fois la même commande. | 1. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 2. ReleaseApplied(p1,t1,7;q1) ; 3. ReleaseResponded(204,applied;q1) ; 4. ReleaseReceivedByGateway(v1,K1,G1,t1;q2) ; 5. ReleaseNoOp(p1,t1,empty,not_owner;q2) ; 6. ReleaseResponded(204,noop;q2) |
| PT-OBS-08 | ADV-PEER | OBS-02-P05, OBS-02-P06 | Le pair admis essaie QUIC puis le tunnel. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. AdversaryMessageInjected(quic,release,s1) ; 6. RequestRejected(s1,protocol,none,unknown_message) ; 7. QuicConnectionClosed(s1,gateway,empty) ; 8. NegotiationPermitReleased(s1,closed) ; 9. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 10. ReleaseApplied(p1,t1,7;q1) ; 11. ReleaseResponded(204,applied;q1) |
| PT-OBS-17 | ADV-PEER | OBS-02-P01, OBS-02-P02, OBS-02-P03, OBS-02-P04 | Le pair admis, en static_psk, envoie deux fois la même commande sans effet. | 1. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 2. ReleaseNoOp(p1,t1,preparing,not_owner;q1) ; 3. ReleaseResponded(204,noop;q1) ; 4. ReleaseReceivedByGateway(v1,K1,G1,t1;q2) ; 5. ReleaseNoOp(p1,t1,configured_static,not_owner;q2) ; 6. ReleaseResponded(204,noop;q2) |
| PT-OBS-18 | ADV-PEER | OBS-02-P05, OBS-02-P06 | Le pair admis, en static_psk, essaie QUIC puis le tunnel. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. AdversaryMessageInjected(quic,release,s1) ; 6. RequestRejected(s1,protocol,none,unknown_message) ; 7. QuicConnectionClosed(s1,gateway,empty) ; 8. NegotiationPermitReleased(s1,closed) ; 9. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 10. ReleaseNoOp(p1,t1,configured_static,not_owner;q1) ; 11. ReleaseResponded(204,noop;q1) |
| PT-OBS-09 | ADV-NET | OBS-03-P01, OBS-03-P02, OBS-03-P03, OBS-03-P04, OBS-03-P05 | Le WAN anonyme ouvre des connexions sous les budgets. | 1. QuicAddressValidated(a9,s8) ; 2. NegotiationPermitAcquired(s8) ; 3. QuicAddressValidated(a9,s9) ; 4. NegotiationPermitAcquired(s9) ; 5. QuicConnectionClosed(s8,gateway,tls_alert) ; 6. NegotiationPermitReleased(s8,closed) ; 7. QuicConnectionClosed(s9,gateway,tls_alert) ; 8. NegotiationPermitReleased(s9,closed) ; 9. QuicAddressValidated(a1,s1) tau=0 ; 10. NegotiationPermitAcquired(s1) tau=0 ; 11. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 12. TlsFingerprintResolved(s1,f1,p1) tau=0 |
| PT-OBS-10 | ADV-PEER | OBS-03-P03, OBS-03-P06, OBS-03-P08 | Un pair admis enchaîne des connexions. | 1. QuicAddressValidated(a1,s1) tau=0 ; 2. NegotiationPermitAcquired(s1) tau=0 ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 4. TlsFingerprintResolved(s1,f1,p1) tau=0 ; 5. ChallengeIssued(g1,s1,c1,b1,p1) tau=1 ; 6. QuicConnectionClosed(s1,gateway,idle) tau=40 ; 7. NegotiationPermitReleased(s1,closed) tau=40 ; 8. QuicAddressValidated(a1,s2) tau=41 ; 9. NegotiationPermitAcquired(s2) tau=41 ; 10. ChannelAuthenticatedAtGateway(s2,f1,client) tau=41 ; 11. TlsFingerprintResolved(s2,f1,p1) tau=41 ; 12. ChallengeIssued(g1,s2,c2,b1,p1) tau=42 ; 13. QuicAddressValidated(a2,s3) tau=43 ; 14. NegotiationPermitAcquired(s3) tau=43 ; 15. ChannelAuthenticatedAtGateway(s3,f2,client) tau=43 ; 16. TlsFingerprintResolved(s3,f2,p2) tau=43 ; 17. ChallengeIssued(g1,s3,c3,b1,p2) tau=44 ; 18. QuicConnectionClosed(s2,gateway,negotiation_committed) tau=45 ; 19. NegotiationPermitReleased(s2,finished) tau=45 ; 20. QuicConnectionClosed(s3,gateway,negotiation_committed) tau=46 ; 21. NegotiationPermitReleased(s3,finished) tau=46 |
| PT-OBS-11 | ADV-C-TLS | OBS-03-P06 | Une clé TLS divulguée ouvre une seconde connexion pour le même pair, depuis une autre adresse. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. QuicAddressValidated(a7,s2) ; 7. NegotiationPermitAcquired(s2) ; 8. ChannelAuthenticatedAtGateway(s2,f1,client) ; 9. TlsFingerprintResolved(s2,f1,p1) ; 10. ChallengeIssued(g1,s2,c2,b1,p1) |
| PT-OBS-12 | ADV-PEER, ADV-NET | OBS-03-P07 | Trames partielles jusqu'à l'échéance. | 1. QuicAddressValidated(a1,s1) tau=0 ; 2. NegotiationPermitAcquired(s1) tau=0 ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 4. TlsFingerprintResolved(s1,f1,p1) tau=0 ; 5. ChallengeIssued(g1,s1,c1,b1,p1) tau=1 ; 6. AdversaryMessageInjected(quic,partial_frame,s1) tau=40 ; 7. AdversaryMessageInjected(quic,partial_frame,s1) tau=80 ; 8. TimerExpired(absolute_lifetime,gateway,s1) tau=90 ; 9. QuicConnectionClosed(s1,gateway,absolute_lifetime) tau=90 ; 10. NegotiationPermitReleased(s1,deadline) tau=90 ; 11. ClockRead(gateway,monotonic,100,admission) tau=100 |
| PT-OBS-13 | ADV-NET | OBS-03-P09 | Trois postes légitimes derrière une adresse. | 1. QuicAddressValidated(a1,s1) tau=0 ; 2. NegotiationPermitAcquired(s1) tau=0 ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) tau=0 ; 4. TlsFingerprintResolved(s1,f1,p1) tau=0 ; 5. QuicAddressValidated(a1,s2) tau=1 ; 6. NegotiationPermitAcquired(s2) tau=1 ; 7. ChannelAuthenticatedAtGateway(s2,f2,client) tau=1 ; 8. TlsFingerprintResolved(s2,f2,p2) tau=1 ; 9. QuicAddressValidated(a1,s3) tau=2 ; 10. NegotiationPermitAcquired(s3) tau=2 ; 11. ChannelAuthenticatedAtGateway(s3,f3,client) tau=2 ; 12. TlsFingerprintResolved(s3,f3,p3) tau=2 |
| PT-OBS-14 | ADV-PEER | OBS-04-P06 | Le pair admis envoie sa plus grande requête valide. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. RequestReceived(s1,t1;r1) ; 7. ResponseSent(s1,t1) ; 8. ConfirmationReceived(s1,t1) ; 9. CommitSigned(p1,t1,c1,7,ml_kem;g1) ; 10. QuicConnectionClosed(s1,gateway,negotiation_committed) ; 11. NegotiationPermitReleased(s1,finished) |
| PT-OBS-15 | ADV-PEER | OBS-04-P04 | Le pair admis ouvre un second flux. | 1. QuicAddressValidated(a1,s1) ; 2. NegotiationPermitAcquired(s1) ; 3. ChannelAuthenticatedAtGateway(s1,f1,client) ; 4. TlsFingerprintResolved(s1,f1,p1) ; 5. ChallengeIssued(g1,s1,c1,b1,p1) ; 6. AdversaryMessageInjected(quic,extra_stream,s1) ; 7. QuicConnectionClosed(s1,gateway,stream_limit) ; 8. NegotiationPermitReleased(s1,error) |
| PT-OBS-16 | ADV-NET | OBS-05-P03, OBS-05-P06, OBS-05-P08 | Le banc lit la mémoire avant l'effacement, puis les deux disques. | 1. CommitSigned(p1,t1,c1,7,ml_kem;g1) ; 2. SecretDisclosed(previous_psk,gateway,t1,memory,1,during) ; 3. GatewaySecretZeroized(previous_psk,t1) ; 4. SecretDisclosed(static_psk,gateway,g1,storage,2,after) ; 5. SecretDisclosed(client_certificate,client,g1,storage,3,after) |
| PT-OBS-19 | ADV-NET | OBS-05-P09, OBS-05-P10 | Une sonde par interface, depuis le réseau. | 1. AdversaryMessageInjected(quic,initial,s1) ; 2. QuicAddressValidated(a1,s1) ; 3. AdversaryMessageInjected(quic,initial,s2) ; 4. QuicAddressValidated(v1,s2) ; 5. AdversaryMessageInjected(quic,initial,s3) |
| PT-OBS-20 | ADV-PEER | OBS-05-P11 | Deux pairs, dont un malveillant, envoient chacun une commande par leur tunnel. | 1. ReleaseReceivedByGateway(v1,K1,G1,t1;q1) ; 2. ReleaseReceivedByGateway(v2,K2,G1,t2;q2) |
<!-- END:profils -->

## Contre-traces : ce qui réfute chaque énoncé

<!-- BEGIN:contretraces -->
| Contre-trace | Fiche | Ce qu'elle montre | Événements |
| --- | --- | --- | --- |
| CT-OBS-01 | OBS-01-P01 | Admission retirée dans la dernière fenêtre du commit : un refus de fond reçoit internal (F-03). | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; RequestRejected(s1,confirmation,internal,admission_removed) ; QuicConnectionClosed(s1,gateway,confirmation_rejected) ; NegotiationPermitReleased(s1,closed) |
| CT-OBS-02 | OBS-01-P02 | La raison de fermeture nomme l'étage. | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; ChallengeIssued(g1,s1,c1,b1,p1) ; RequestReceived(s1,t1;r1) ; RequestRejected(s1,signature,rejected,bad_signature) ; QuicConnectionClosed(s1,gateway,negotiation_rejected) ; NegotiationPermitReleased(s1,closed) ; QuicAddressValidated(a1,s2) ; NegotiationPermitAcquired(s2) ; ChannelAuthenticatedAtGateway(s2,f1,client) ; TlsFingerprintResolved(s2,f1,p1) ; ChallengeIssued(g1,s2,c2,b1,p1) ; RequestReceived(s2,t2;r2) ; RequestRejected(s2,floor,rejected,below_floor) ; QuicConnectionClosed(s2,gateway,below_floor) ; NegotiationPermitReleased(s2,closed) |
| CT-OBS-03 | OBS-01-P03 | Un certificat non admis reçoit une trame d'erreur. | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f8,client) ; TlsFingerprintResolved(s1,f8,none) ; RequestRejected(s1,peer,rejected,unknown_fingerprint) |
| CT-OBS-04 | OBS-01-P04 | Le certificat révoqué ferme avec une raison propre. | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f8,client) ; TlsFingerprintResolved(s1,f8,none) ; RequestRejected(s1,peer,none,unknown_fingerprint) ; QuicConnectionClosed(s1,gateway,rejected_no_frame) ; NegotiationPermitReleased(s1,closed) ; QuicAddressValidated(a1,s2) ; NegotiationPermitAcquired(s2) ; ChannelAuthenticatedAtGateway(s2,f9,client) ; TlsFingerprintResolved(s2,f9,none) ; RequestRejected(s2,peer,none,revoked_peer) ; QuicConnectionClosed(s2,gateway,revoked) ; NegotiationPermitReleased(s2,closed) |
| CT-OBS-05 | OBS-01-P05 | La requête qui nomme un pair admis va jusqu'à la signature. | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; ChallengeIssued(g1,s1,c1,b1,p1) ; RequestReceived(s1,t1;r1) ; RequestRejected(s1,signature,rejected,foreign_key) ; QuicConnectionClosed(s1,gateway,negotiation_rejected) ; NegotiationPermitReleased(s1,closed) ; QuicAddressValidated(a1,s2) ; NegotiationPermitAcquired(s2) ; ChannelAuthenticatedAtGateway(s2,f1,client) ; TlsFingerprintResolved(s2,f1,p1) ; ChallengeIssued(g1,s2,c2,b1,p1) ; RequestReceived(s2,t2;r2) ; RequestRejected(s2,wireguard_key,rejected,foreign_key) ; QuicConnectionClosed(s2,gateway,negotiation_rejected) ; NegotiationPermitReleased(s2,closed) |
| CT-OBS-06 | OBS-01-P06 | Le retrait est appliqué au pair nommé par le corps. | ReleaseReceivedByGateway(v1,K2,G1,t2;q1) ; ReleaseApplied(p2,t2,7;q1) ; ReleaseResponded(204,applied;q1) |
| CT-OBS-07 | OBS-01-P07 | Engagement de la v4 : même valeur tant que le PSK ne change pas ; le test d'égalité relie s1 et s2, pas s3 et s4. | StaticPskConfigured(K1,q1) ; QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; ChallengeIssued(g1,s1,c1,b1,p1) ; RequestSent(s1,t1;c1,G1,1000,static_psk,r1) ; QuicConnectionClosed(s1,gateway,closed) ; NegotiationPermitReleased(s1,closed) ; QuicAddressValidated(a1,s2) ; NegotiationPermitAcquired(s2) ; ChannelAuthenticatedAtGateway(s2,f1,client) ; TlsFingerprintResolved(s2,f1,p1) ; ChallengeIssued(g1,s2,c2,b1,p1) ; RequestSent(s2,t2;c2,G1,2000,static_psk,r2) ; QuicConnectionClosed(s2,gateway,closed) ; NegotiationPermitReleased(s2,closed) ; QuicAddressValidated(a1,s3) ; NegotiationPermitAcquired(s3) ; ChannelAuthenticatedAtGateway(s3,f1,client) ; TlsFingerprintResolved(s3,f1,p1) ; ChallengeIssued(g1,s3,c3,b1,p1) ; RequestSent(s3,t3;c3,G1,3000,static_psk,r3) ; QuicConnectionClosed(s3,gateway,closed) ; NegotiationPermitReleased(s3,closed) ; StaticPskConfigured(K1,q2) ; QuicAddressValidated(a1,s4) ; NegotiationPermitAcquired(s4) ; ChannelAuthenticatedAtGateway(s4,f1,client) ; TlsFingerprintResolved(s4,f1,p1) ; ChallengeIssued(g1,s4,c4,b1,p1) ; RequestSent(s4,t4;c4,G1,4000,static_psk,r4) |
| CT-OBS-30 | OBS-01-P07 | Engagement qui laisse fuir une empreinte stable du PSK, suivie de l'identifiant de transaction : quatre valeurs distinctes, mais la partie stable relie s1 et s2, pas s3 et s4. | StaticPskConfigured(K1,q1) ; QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; ChallengeIssued(g1,s1,c1,b1,p1) ; RequestSent(s1,t1;c1,G1,1000,static_psk,r1) ; QuicConnectionClosed(s1,gateway,closed) ; NegotiationPermitReleased(s1,closed) ; QuicAddressValidated(a1,s2) ; NegotiationPermitAcquired(s2) ; ChannelAuthenticatedAtGateway(s2,f1,client) ; TlsFingerprintResolved(s2,f1,p1) ; ChallengeIssued(g1,s2,c2,b1,p1) ; RequestSent(s2,t2;c2,G1,2000,static_psk,r2) ; QuicConnectionClosed(s2,gateway,closed) ; NegotiationPermitReleased(s2,closed) ; QuicAddressValidated(a1,s3) ; NegotiationPermitAcquired(s3) ; ChannelAuthenticatedAtGateway(s3,f1,client) ; TlsFingerprintResolved(s3,f1,p1) ; ChallengeIssued(g1,s3,c3,b1,p1) ; RequestSent(s3,t3;c3,G1,3000,static_psk,r3) ; QuicConnectionClosed(s3,gateway,closed) ; NegotiationPermitReleased(s3,closed) ; StaticPskConfigured(K1,q2) ; QuicAddressValidated(a1,s4) ; NegotiationPermitAcquired(s4) ; ChannelAuthenticatedAtGateway(s4,f1,client) ; TlsFingerprintResolved(s4,f1,p1) ; ChallengeIssued(g1,s4,c4,b1,p1) ; RequestSent(s4,t4;c4,G1,4000,static_psk,r4) |
| CT-OBS-08 | OBS-01-P08 | Le refus après vérification de signature dure 30 unités de plus que le refus au premier rang. | RequestReceived(s1,t1;r1) tau=0 ; RequestRejected(s1,challenge,rejected,no_challenge) tau=1 ; RequestReceived(s2,t2;r2) tau=10 ; RequestRejected(s2,signature,rejected,bad_signature) tau=41 |
| CT-OBS-09 | OBS-01-P09 | Signature de confirmation invalide : le journal ne dit que « rejected » (F-01). | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; RequestRejected(s1,confirmation,rejected,bad_confirmation_signature) |
| CT-OBS-31 | OBS-01-P09 | Plan de données illisible pendant l'attente du handshake : le journal ne dit que « internal » (F-01, cas 8). | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; ConfirmationReceived(s1,t1) ; RequestRejected(s1,internal,internal,data_plane_unreadable) |
| CT-OBS-29 | OBS-01-P06 | Gateway sans service de négociation : un release qui nomme un autre pair reçoit 204 (F-05). | ReleaseReceivedByGateway(v1,K2,G1,t2;q1) ; ReleaseNoOp(p1,t2,no_service,no_service;q1) ; ReleaseResponded(204,noop;q1) |
| CT-OBS-10 | OBS-02-P01 | Un slot vide reçoit 404. | ReleaseResponded(404,noop;q1) |
| CT-OBS-11 | OBS-02-P02 | 204 rendu avant la décision. | ReleaseResponded(204,applied;q1) ; ReleaseApplied(p1,t1,7;q1) |
| CT-OBS-12 | OBS-02-P03 | Écriture du plan de données en échec sur le slot détenu, commande sans effet sur le slot vide (F-04). | ReleaseResponded(500,failed;q1) ; ReleaseNoOp(p1,t1,empty,not_owner;q2) ; ReleaseResponded(204,noop;q2) |
| CT-OBS-13 | OBS-02-P04 | 200 pour le retrait, 204 sans effet. | ReleaseResponded(200,applied;q1) ; ReleaseResponded(204,noop;q2) |
| CT-OBS-14 | OBS-02-P05 | La commande traitée a pour source la connexion QUIC. | AdversaryMessageInjected(quic,release,s1) ; ReleaseReceivedByGateway(s1,K1,G1,t1;q1) |
| CT-OBS-15 | OBS-02-P06 | Le release sur QUIC reçoit rejected. | AdversaryMessageInjected(quic,release,s1) ; RequestRejected(s1,protocol,rejected,unknown_message) |
| CT-OBS-16 | OBS-03-P01 | Permis pris avant la validation de l'adresse. | NegotiationPermitAcquired(s1) ; QuicAddressValidated(a1,s1) |
| CT-OBS-17 | OBS-03-P02 | TLS achevé après la libération du permis. | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; NegotiationPermitReleased(s1,error) ; ChannelAuthenticatedAtGateway(s1,f1,client) |
| CT-OBS-18 | OBS-03-P03 | 129 permis tenus en même temps, chacun d'une source différente. | 129 fois [QuicAddressValidated(a#,s#) tau=1 ; NegotiationPermitAcquired(s#) tau=1] |
| CT-OBS-19 | OBS-03-P04 | 33 permis tenus par une même source. | 33 fois [QuicAddressValidated(a1,s#) tau=1 ; NegotiationPermitAcquired(s#) tau=1] |
| CT-OBS-20 | OBS-03-P05 | 33 tentatives d'une source dans une fenêtre, toutes admises et chacune fermée aussitôt. | 33 fois [QuicAddressValidated(a1,s#) tau=1 ; NegotiationPermitAcquired(s#) tau=1 ; NegotiationPermitReleased(s#,closed) tau=1] |
| CT-OBS-21 | OBS-03-P06 | Recouvrement de certificats : cinq connexions avec l'empreinte f1 et cinq avec f2, même pair (F-02). | 5 fois [TlsFingerprintResolved(s#,f1,p1) tau=1 ; ChallengeIssued(g1,s#,c#,b1,p1) tau=1] ; 5 fois [TlsFingerprintResolved(u#,f2,p1) tau=2 ; ChallengeIssued(g1,u#,d#,b1,p1) tau=2] |
| CT-OBS-22 | OBS-03-P07 | L'échéance est repoussée à chaque trame ; permis rendu à 130 secondes. | QuicAddressValidated(a1,s1) tau=0 ; NegotiationPermitAcquired(s1) tau=0 ; AdversaryMessageInjected(quic,partial_frame,s1) tau=80 ; ClockRead(gateway,monotonic,100,admission) tau=100 ; NegotiationPermitReleased(s1,deadline) tau=130 |
| CT-OBS-23 | OBS-03-P08 | Fermeture pendant l'attente du handshake : le permis reste tenu à l'admission suivante (F-06). | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ConfirmationReceived(s1,t1) ; QuicConnectionClosed(s1,orion,abandoned) ; QuicAddressValidated(a1,s2) ; NegotiationPermitAcquired(s2) ; NegotiationPermitReleased(s1,confirmation_timeout) |
| CT-OBS-24 | OBS-03-P09 | Un poste légitime attend 15 secondes. | QuicAddressValidated(a1,s1) tau=0 ; ChannelAuthenticatedAtGateway(s1,f1,client) tau=15 |
| CT-OBS-25 | OBS-04-P04 | Le second flux est lu : une requête arrive. | AdversaryMessageInjected(quic,extra_stream,s1) ; RequestReceived(s1,t1;r1) ; QuicConnectionClosed(s1,gateway,stream_limit) |
| CT-OBS-26 | OBS-04-P06 | Datagrammes de 1452 octets après découverte de MTU. | QuicAddressValidated(a1,s1) ; NegotiationPermitAcquired(s1) ; ChannelAuthenticatedAtGateway(s1,f1,client) ; TlsFingerprintResolved(s1,f1,p1) ; ChallengeIssued(g1,s1,c1,b1,p1) ; RequestReceived(s1,t1;r1) ; ResponseSent(s1,t1) ; ConfirmationReceived(s1,t1) ; CommitSigned(p1,t1,c1,7,ml_kem;g1) ; QuicConnectionClosed(s1,gateway,negotiation_committed) ; NegotiationPermitReleased(s1,finished) |
| CT-OBS-32 | OBS-05-P08 | La clé ML-DSA du client est lue sur la copie du disque du poste. | SecretDisclosed(client_mldsa_private,client,g1,storage,1,after) |
| CT-OBS-33 | OBS-05-P09 | Une sonde du réseau local aboutit. | AdversaryMessageInjected(quic,initial,s3) ; QuicAddressValidated(a3,s3) |
| CT-OBS-34 | OBS-05-P10 | La sonde par wg_iface reste sans réponse. | AdversaryMessageInjected(quic,initial,s1) ; QuicAddressValidated(a1,s1) ; AdversaryMessageInjected(quic,initial,s2) |
| CT-OBS-35 | OBS-05-P11 | Un pair envoie une commande avec la VIP d'un autre pair, et l'API la reçoit. | ReleaseReceivedByGateway(v2,K2,G1,t2;q1) |
| CT-OBS-27 | OBS-05-P03 | Une copie résiduelle est lue après l'effacement. | GatewaySecretZeroized(previous_psk,t1) ; SecretDisclosed(previous_psk,gateway,t1,memory,1,after) |
| CT-OBS-28 | OBS-05-P06 | La clé ML-DSA de la gateway est lue sur la copie du disque. | SecretDisclosed(gateway_mldsa_private,gateway,g1,storage,1,after) |
<!-- END:contretraces -->

## Traces conformes : ce qui ne doit pas être réfuté

<!-- BEGIN:conformes -->
| Trace conforme | Fiches qui restent vraies | Ce qu'elle montre | Événements |
| --- | --- | --- | --- |
| CF-OBS-01 | OBS-03-P06, OBS-03-P05, OBS-03-P04, OBS-03-P03 | Un seul certificat : huit connexions résolues à 0 s demandent leur challenge à 40 s, puis huit autres sont résolues et servies à 60 s. Deux fenêtres, huit tentatives chacune. | 8 fois [QuicAddressValidated(a1,s#) tau=0 ; NegotiationPermitAcquired(s#) tau=0 ; TlsFingerprintResolved(s#,f1,p1) tau=0] ; 8 fois [ChallengeIssued(g1,s#,c#,b1,p1) tau=40] ; 8 fois [QuicAddressValidated(a1,u#) tau=60 ; NegotiationPermitAcquired(u#) tau=60 ; TlsFingerprintResolved(u#,f1,p1) tau=60 ; ChallengeIssued(g1,u#,d#,b1,p1) tau=60] |
| CF-OBS-02 | OBS-03-P05, OBS-03-P04, OBS-03-P03, OBS-03-P01 | La première tentative de a1, à 0 s, est comptée puis refusée parce que 128 autres sources tiennent les 128 places ; 31 tentatives à 59 s et 32 à 60 s sont admises, chacune fermée aussitôt. | 128 fois [QuicAddressValidated(b#,h#) tau=0 ; NegotiationPermitAcquired(h#) tau=0] ; QuicAddressValidated(a1,x1) tau=0 ; QuicConnectionClosed(x1,gateway,refused) tau=0 ; 128 fois [NegotiationPermitReleased(h#,closed) tau=30] ; 31 fois [QuicAddressValidated(a1,s#) tau=59 ; NegotiationPermitAcquired(s#) tau=59 ; NegotiationPermitReleased(s#,closed) tau=59] ; 32 fois [QuicAddressValidated(a1,u#) tau=60 ; NegotiationPermitAcquired(u#) tau=60 ; NegotiationPermitReleased(u#,closed) tau=60] |
<!-- END:conformes -->

## Écarts relevés entre contrat et code

<!-- BEGIN:constats -->
| Constat | Gravité et classement | Écart relevé | Contrat | Code | Fiche | Contre-trace |
| --- | --- | --- | --- | --- | --- | --- |
| F-01 | moyenne ; corrigé sur main : cas (1) et (3) à (8) par 8c3c57ad et 7b637123 (Helios 6.11.20), cas (2) par 04f04884 et 7cece268 (Helios 6.11.30), fiche D-199 ; les cartes qui citent F-01 décrivent le code de 4e66feec et sont à réexaminer | Le motif d'un refus de négociation n'est pas nommé au journal dans les cas suivants. Refus rejected : (1) signature de confirmation invalide ; (2) confirmation muette, illisible ou étrangère, qu'aucune ligne ne distingue (la ligne de rollback ne dit pas pourquoi) ; (3) transaction absente du registre, à la confirmation ou à la relecture de confiance ; (4) pair retiré, ou plancher relevé, juste avant la réservation ; (5) pair absent ou sans plancher à l'élévation du plancher. Refus internal : (6) transaction absente, ou génération changée, au dernier verrou avant la signature ; (7) échec de la signature du commit, dont l'erreur est jetée ; (8) échec de lecture du plan de données pendant l'attente du handshake, dont l'erreur est jetée elle aussi. Au cas (4), la ligne générale dit seulement « refused by the gateway » ; aux cas (1), (3) et (5) à (8), elle dit seulement rejected ou internal. | §5.3 : Le motif réel est journalisé côté gateway, en clair et nommé, dans le journal protégé du service — jamais sur le réseau | `crates/heliosd/src/key_negotiation/protocol.rs:566`, `crates/aether-key-negotiation/src/server.rs:642`, `crates/heliosd/src/key_negotiation/protocol.rs:538`, `crates/heliosd/src/key_negotiation/protocol.rs:693`, `crates/heliosd/src/key_negotiation/protocol.rs:260`, `crates/heliosd/src/key_negotiation/protocol.rs:266`, `crates/heliosd/src/key_negotiation/transaction.rs:675`, `crates/heliosd/src/key_negotiation/protocol.rs:743`, `crates/heliosd/src/key_negotiation/protocol.rs:747`, `crates/heliosd/src/key_negotiation/protocol.rs:763`, `crates/heliosd/src/key_negotiation/protocol.rs:609`, `crates/heliosd/src/key_negotiation/transaction.rs:1842` à `4e66feec` | OBS-01-P09 | CT-OBS-09 |
| F-02 | faible ; corrigé sur main par 7b637123 (Helios 6.11.20), fiche D-200 ; OBS-03-P06 réexaminée à 0d737402. Texte du §4.5 à 4e66feec : « seconde limite porte sur l'empreinte admise et donc sur le pair, indépendamment des adresses qu'il utilise » | Le budget de 8 négociations par minute est compté par empreinte de certificat, non par pair. Pendant un recouvrement, l'empreinte active et la suivante se résolvent vers le même pair et ont chacune leur budget : jusqu'à 16 par fenêtre. | §4.5 : seconde limite porte sur le pair que désigne l'empreinte admise, indépendamment des adresses qu'il utilise et du certificat présenté | `crates/aether-key-negotiation/src/server.rs:395`, `crates/aether/src/certificates/state/client_identity.rs:527` à `4e66feec` | OBS-03-P06 | CT-OBS-21 |
| F-03 | faible ; corrigé sur main par 7b637123 (Helios 6.11.20), fiche D-201 ; les cartes qui citent F-03 sont à réexaminer à la nouvelle révision | Le retrait d'une admission reçoit rejected au premier contrôle du commit et internal au second (fenêtre entre les deux verrous) : une même cause privée donne deux codes, et un refus reçoit le code réservé aux pannes. | §5.3 : \| rejected \| demande refusée \| tout refus après authentification, hors internal \| | `crates/heliosd/src/key_negotiation/protocol.rs:743`, `crates/heliosd/src/key_negotiation/protocol.rs:648` à `4e66feec` | OBS-01-P01 | CT-OBS-01 |
| F-04 | faible ; corrigé sur main par b4bc2474 et d4303fd4 (Helios 6.11.32), fiche D-202 ; OBS-02-P03 et OBS-02-P04 réexaminées à ce55dac4 ; CT-OBS-12 reste la trace que le code ne produit plus | Le statut 500 n'est atteint, pour l'écriture en échec, que si la commande nomme le propriétaire committé : il révèle l'état du slot, que §7.5 dit ne jamais révéler dans la phrase qui précède la table prévoyant 500. | §7.5 : Les statuts HTTP sont bornés et ne révèlent jamais l'état du slot | `crates/heliosd/src/key_negotiation/protocol.rs:949` à `4e66feec` | OBS-02-P03 | CT-OBS-12 |
| F-05 | faible ; corrigé sur main au contrat par b4bc2474 (Helios 6.11.32), fiche D-203 : §7.5 décrit la gateway sans service ; portée d'OBS-01-P06 à restreindre à une gateway qui a ce service. Ligne 204 du §7.5 à 4e66feec : « commande authentifiée, qu'elle ait retiré le propriétaire courant ou produit un no-op » | Sans service de négociation configuré, l'API répond 204 (comportement voulu, dit par un commentaire du code) à tout corps lisible de la bonne version, avant de comparer la clé nommée et de vérifier la signature ; §7.5 réserve 204 à une commande authentifiée et prévoit 403. | §7.5 : \| 204 \| commande authentifiée, qu'elle ait retiré le propriétaire courant, produit un no-op ou échoué sur une panne qui dépend du slot | `crates/helios-api/src/key_negotiation.rs:223` à `4e66feec` | OBS-01-P06 | CT-OBS-29 |
| F-06 | faible ; corrigé sur main par 573b1a38 et 8f6beb24 (Helios 6.11.34), fiche D-204 ; OBS-03-P08 réexaminée à e53942de ; CT-OBS-23 reste la trace que le code ne produit plus | Pendant prepare, puis pendant l'attente du handshake dans confirm (45 secondes au plus), aucune branche n'observe la fermeture de la connexion : le permis global et la place de la source restent tenus après elle, jusqu'à la preuve, au délai ou aux 90 secondes. La fermeture, que §11.3 compte parmi les causes de rollback, n'en déclenche donc aucun avant la fin de ces appels. | §4.5 : La place est rendue dès que la connexion se termine, quelle qu'en soit la cause | `crates/aether-key-negotiation/src/server.rs:675`, `crates/heliosd/src/key_negotiation/protocol.rs:619`, `crates/aether-key-negotiation/src/server.rs:582` à `4e66feec` | OBS-03-P08 | CT-OBS-23 |
<!-- END:constats -->

## Réceptions

<!-- BEGIN:receptions -->
| Réception | De | Élément | Suite | Réponse | Fiches |
| --- | --- | --- | --- | --- | --- |
| RX-01 | PROP-FRA | OBS-03 : permis et budgets ; OBS-01 : codes des refus. | reprise | Permis et budgets énoncés avec leurs constantes ; codes des refus énoncés sur les étages de PROP-FRA, repris mot pour mot. | OBS-01-P01, OBS-01-P02, OBS-03-P03, OBS-03-P04, OBS-03-P05, OBS-03-P06, OBS-03-P07 |
| RX-02 | PROP-IDE | OBS-01 : le message de refus d'un doublon d'empreinte nomme les deux clés WireGuard (config.rs) ; codes publics de refus non énoncés. | reprise | Codes publics : OBS-01-P01. Message de doublon : à la révision lue, config.rs désigne les deux entrées par leur position et leur nom, sans aucune clé ; il est destiné à l'exploitant qui charge la configuration et ne passe pas sur le réseau. La part « nomme les deux clés » n'a donc plus d'objet. | OBS-01-P01 |
<!-- END:receptions -->

## Révisions (SG-7, à approuver par le relecteur)

<!-- BEGIN:revisions -->
| Révision | Changement | Motif |
| --- | --- | --- |
| R-01 | ChallengeIssued, RequestSent, RequestReceived, RequestAccepted et CommitSigned gardent les arguments que leur donnent PROP-FRA et PROP-IDE ; la clé WireGuard nommée et l'engagement statique sont des projections de la requête, cwg(req) et commitment(req). Un argument est ajouté aux quatre événements de release : l'identifiant de la commande. | Un événement n'a qu'une signature pour TAM-11 ; l'égalité avec les deux registres est contrôlée (O-14). Sans identifiant, un statut de release ne se rattache pas à sa commande. |
| R-02 | OBS-01 sépare énoncés de trace (P01, P03, P06, P09, nature Audit) et équivalences (P02, P04, P05, P07). | MEN-22 : un code uniforme n'établit pas une équivalence. Le catalogue ne donne pas la nature État à OBS-01. |
| R-03 | Les équivalences comparent deux exécutions jumelles nommées par un prédicat, temps exclu ; OBS-01-P07 compare deux systèmes par tous les tests de l'observateur, et non les seules valeurs de l'engagement ; les deux refus d'une paire sont dans la même phase ; l'étage internal est exclu d'OBS-01-P02. | §5.3 permet à un pair admis de distinguer internal ; Q-04 laissait le choix des paires à ce lot. |
| R-04 | La réponse uniforme du release a deux énoncés : sans exception (P03), puis échec d'écriture écarté (P04). | CT-37 : lecture B d'abord, lecture A ensuite. P03 est attendue contredite. |
| R-05 | « Par fenêtre de 60 secondes » est lu comme une fenêtre fixe, ouverte par la première tentative comptée. Une tentative est comptée à QuicAddressValidated pour la source, à TlsFingerprintResolved vers un pair pour l'identité, qu'elle soit admise ensuite ou non. Conséquence par calcul, à cheval sur deux fenêtres : au plus 63 admissions d'une source dans un intervalle de 60 secondes ouvert à un bout, 64 si les deux bornes sont comprises. | §13 étape 2 compte les handshakes avant les deux plafonds, et l'identité après la résolution de l'empreinte. §4.5 donne 96 connexions en 90 secondes, ce qui demande trois fenêtres fixes : 96 est un majorant, le calcul de la relecture donne 95 connexions vivantes au plus. Une fenêtre glissante donnerait 64. |
| R-06 | Le budget par identité est énoncé par pair, pas par empreinte de certificat. | §4.5 conclut « et donc sur le pair » ; c'est la lecture la plus sûre des deux. |
| R-07 | L'échéance de 90 secondes part de la validation de l'adresse. | Q-11 laisse le départ ouvert ; le plus tôt des départs est le plus défavorable. |
| R-08 | OBS-03-P08 (place rendue à la fermeture) est ajoutée au catalogue. | §4.5 l'écrit ; sans elle, la borne par source se tient mais la place d'une connexion finie reste prise. |
| R-09 | Le journal du motif privé est placé dans OBS-01 (P09), non dans OBS-02. | §5.3 porte sur les refus de négociation ; §7.5 n'impose rien de tel au release. |
| R-10 | OBS-04 et OBS-05 ont neuf fiches sans événement, exemptées des règles de trace. | Tailles, configuration, contenu du journal, copies, écritures et appels de bibliothèque ne sont pas des événements du référentiel. |
| R-11 | Le pare-feu et le plan de données d'OBS-05 ont trois fiches Cible ouvertes (P09 à P11), portées par EXP-09, qui reçoit OBS-05 au registre des tâches. | Décision de la session hôte pour le pare-feu. Pour le plan de données, EXP-09 est le lot ouvert qui convient : son livrable est l'observation de la provenance, du routage et de l'état du tunnel, et il mesure déjà IFC-07.c3 et IFC-07.c4. EXP-03 est accepté et n'est pas rouvert. |
| R-12 | Les fiches d'OBS-05 disent quel hôte est lu et revendiquent un profil hors noyau, dont ADV-HOST-CLI dès que le poste client est lu ; P05, P09, P10 et P11 ne lisent aucun état local et revendiquent un profil du noyau. | Réserve N-3 de B12 : le noyau ne porte pas la lecture du stockage ni du journal ; MEN-24 couvre aussi le poste. |

| Événement | Arguments ajoutés | Arguments retirés |
| --- | --- | --- |
| ChallengeIssued | gateway | expires_in_secs |
| RequestSent | challenge, target, timestamp, req | client_nonce, candidate_id_model |
| RequestReceived | req |  |
| RequestAccepted | target, timestamp, req |  |
| CommitSigned | gateway |  |
| ReleaseReceivedByGateway | release_id |  |
| ReleaseApplied | release_id |  |
| ReleaseNoOp | release_id |  |
| ReleaseResponded | release_id |  |
<!-- END:revisions -->

## Ambiguïtés et lectures retenues

<!-- BEGIN:ambiguites -->
| Ambiguïté | Lecture retenue |
| --- | --- |
| CT-36 | Lecture A, que le texte courant de §5.3 écrit : jamais protocol après la résolution ; une trame indécodable ferme sans trame. |
| CT-56 | Lecture A : après la pose, rejected pour tout refus, internal pour une panne seulement. |
| CT-37 | Lecture B énoncée par OBS-02-P03, puis lecture A par OBS-02-P04 ; les deux verdicts sont rapportés. |
| AMB-38 | La lecture retenue est l'uniformité par observateur : codes et formes, l'étage internal restant visible du seul pair admis. |
| AMB-39 | Chaque équivalence nomme un seul observateur et exclut le temps ; aucune ne vaut pour un observateur passif du réseau (ADV-OBS hors revendication). |
| AMB-42 | Lecture la plus sûre : l'engagement n'ajoute aucun signal aux métadonnées déjà visibles ; OBS-01-P07 l'énonce comme une équivalence observationnelle, pas comme une inégalité de valeurs. |
| Q-04 | Les paires comparées sont fixées par les prédicats twin_* et timing_pair. |
| Q-11 | Départ de l'échéance absolue à la validation de l'adresse (R-07). |
| Q-17 | GatewaySecretZeroized est l'appel d'effacement ; l'absence en mémoire est un autre énoncé, mesuré (OBS-05-P03). |
<!-- END:ambiguites -->

## Limites

<!-- BEGIN:limites -->
- Une trace conforme n'est pas contrôlée comme capable de distinguer l'ancien ancrage des compteurs du nouveau : réduite à ses deux premiers éléments, CF-OBS-02 serait encore acceptée.
- Ne sont pas contrôlés : les identifiants mal formés cités dans un texte (« F-7 »), les propriétés inexistantes citées dans un texte, la prose de PROP-OBS.md hors des blocs engendrés.
- Aucune règle ne contrôle qu'un test de l'observateur est une recette sans valeur propre à une session ; TAM-11 l'obtient par sa modélisation par diff.
- Aucun modèle, test Rust ou essai exécuté : tous les verdicts sont ouverts.
- Aucun énoncé n'établit un temps constant ; OBS-01-P08 est une mesure et le contrat ne revendique rien à ce titre (§17.3, §21).
- Le refus d'une connexion QUIC par le plafond global se voit du WAN : il révèle que la gateway est saturée. Le contrat n'en dit rien ; ce n'est pas un motif privé d'un pair.
- La fermeture rate apprend à un pair que son propre budget est épuisé ; elle est exclue d'OBS-01-P02, dont les deux exécutions sont refusées après la requête.
- Les compteurs supposent qu'une source de la trace est déjà une IPv4 ou un préfixe /64 : le regroupement d'adresses est du code (RUST-05), non une hypothèse prouvée ici.
- L'équité entre pairs derrière une même adresse n'est pas énoncée : le contrat ne la promet pas (MEN-23).
- La durée d'un release n'est portée par aucune nature Cible d'OBS-02 ; EXP-10 peut la relever en complément.
- Bornes du challenge (une demande, 45 secondes) : FRA-01 (PROP-FRA), non répétées ici.
- Le prédicat twin_refusals impose deux refus de la même phase par sa définition ; aucune règle du validateur ne le contrôle, le modèle doit le construire.
- OBS-01-P07 est évaluée ici sur les seuls tests listés par chaque trace ; seul TAM-11 peut parcourir tous les tests de l'observateur.
- La protection des clés d'un poste client non Windows n'est pas énoncée : les phrases citées ne nomment que DPAPI.
- Les traces du registre sont des exemples finis : elles montrent qu'un énoncé est satisfiable et réfutable, non qu'il est vrai.
<!-- END:limites -->

## Réserves transmises

<!-- BEGIN:reserves -->
| Destinataire | Réserve transmise |
| --- | --- |
| SPEC-EVENTS | Arguments ajoutés (R-01), dont l'identifiant de commande des quatre événements de release. |
| SPEC-HYPOTHESES | HC-07 cite un budget de 8 négociations par adresse ; le contrat dit 32 depuis le 24 décembre 2026. |
| TAM-11 | OBS-01-P02, P04, P05, P07 et OBS-02-P03, P04 : paires et observateurs fixés ici ; OBS-02-P03 est attendue contredite et se rapporte telle quelle. OBS-01-P07 se modélise par diff sur le PSK de la seconde session, avec ses deux mutants : l'engagement de la v4, et un engagement dont une partie est stable. |
| TLA-11 | OBS-04 n'a au catalogue aucune nature qu'un modèle TLA+ porte : seules OBS-03-P01 à P06 et P08 lui sont confiées. Les compteurs de fenêtre avancent à QuicAddressValidated et à TlsFingerprintResolved, avant les refus ; CF-OBS-01 et CF-OBS-02 doivent rester acceptées par le modèle. Fermeture et libération du permis (P08) sont une seule étape. |
| TIM-10 | Fenêtres fixes (R-05) et départ de l'échéance (R-07) ; signaler l'écart avec une fenêtre glissante. |
| EXP-07 | L'essai du flux supplémentaire demande un client qui ignore la limite annoncée. |
| EXP-10 | Paires à mesurer et seuil à fixer avant la campagne : OBS-01-P08. |
| EXP-11 | Charge de référence d'OBS-03-P09 ; constater aussi sur cible les bornes B-04 et B-05. |
| EXP-09 | Lot porteur d'OBS-05 depuis cette correction : pare-feu (P09, P10) et origine des paquets du tunnel (P11), en IPv4 et en IPv6 séparément. Fixer la liste des interfaces de l'essai et le nombre de sondes ; P11 mesure ce que HYP-08 suppose. EXP-09 doit dépendre de PROP-OBS avant B48 : le registre ne l'admet qu'après avoir placé B48 après B17 dans BATCHES.yaml. |
| EXP-08 | Le poste client Windows s'ajoute à la gateway : copie du disque sous DPAPI (OBS-05-P08). |
| RUST-05 | Pire message valide (OBS-04-P05) : étendre la mesure aux noms de 255 octets, à la réponse et au corps du release. |
| RUST-06 | Inventaire des sorties, copies et écritures de secrets (OBS-05-P01, P02, P04 pour le TPM, P07 pour DPAPI). |
| RUST-07 | Contrôles d'entrée FIPS : quelle version d'AWS-LC fait lequel (OBS-05-P05). |
<!-- END:reserves -->

## Cas de rejeu : aucun, portés par PROP-FRA

<!-- BEGIN:rejeux -->
| Cas | Message | D'où | Vers où | Phase | Cache | Redémarrage | Divulgation | Profils | Obtient | Présente | Exclu par | Événement attendu | Menaces | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
<!-- END:rejeux -->
