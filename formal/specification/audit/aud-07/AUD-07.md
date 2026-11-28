---
task: AUD-07
batch: B06
repo_sha: 83a0221ef8a8bd728b3d57b56dbe67039baf3488   # tête de campagne ; sources normatives inchangées depuis la baseline fced071d8946c6a9c04ce050b06a9d36b11aafc3
inputs:
  - path: docs/specification/ROTATION-CERTIFICATS.md
    git_blob_or_sha256: e14b521aff0cf643fcbfed761ee5e884072e2627
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed
  - path: docs/adr/ADR-008-ASTRA-AUTORITE-CERTIFICATS.md
    git_blob_or_sha256: 2625df6ec8e53a0066153f2cb859fd96d490abc2
  - path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md
    git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f
  - path: formal/specification/INTERFACE-CONTRACTS.md      # absent de la baseline : blob à la tête 83a0221e
    git_blob_or_sha256: 320259a1fe6679b8e6ffb963a326a6bb0b85825b
  - path: formal/governance/OPEN-QUESTIONS.md              # idem
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf
  - path: formal/ACCEPTANCE-CRITERIA.md                    # idem
    git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf
  - path: formal/governance/tools-pin/RESULT-HEADER.md     # idem
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
tool:
  name: "n/a pour l'analyse (lecture manuelle) ; contrôle d'ancres : python3 + PyYAML"
  version: "python 3.12.3, PyYAML 6.0.1"
command: >-
  python3 -I /tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/aud-07/check_anchors.py formal/specification/audit/aud-07/anchors.yaml
bounds: "n/a : audit documentaire, aucun modèle exécuté. Lecture bornée par le lot (voir limits)."
verdict: ouverte
limits: >-
  Aucun verdict sur IDE-03, ETAT-07 ni Q-07 ; aucune lecture du Rust (AUD-08). ROTATION-CERTIFICATS.md : intégralement lus §0.2, §2.1-2.2, §3, §4, §6.3,
  §7.3-7.5, §9.1-9.3, §10, §11, §13.3, §15. Lus par fenêtres seulement après grep : l.148-160 (§0.5), l.454-506 (§0.10-0.11), l.1966-1990, 2036-2080,
  2140-2158 (§8.1.1), l.3232-3240, 3247-3256, 3292-3303, 3748-3766, 3811-3835, 3872-3880 (§12.3), l.3922-3958 (§12.5), l.4214-4232, 4250-4285 (§14).
  NON LUS : §0.1, §0.3-0.9 (hors l.148-160), §1, §2.3-2.4, §5, §6.1-6.2, §7.1-7.2, §7.6, §8 (hors fenêtres), §9.4-9.6, §12 (hors fenêtres), §13.1-13.2,
  §14 (hors fenêtres), §16-17. NEGOCIATION-DE-CLE-V5.md : lus §3.3-3.4, §8.1-8.4 ; fenêtres l.396-404, 560-568, 733-790, 872-880, 966-974, 1037-1194,
  1519-1665, 1810-1868, 1900-1920, 2247-2339, 2612-2621, 2692-2728 ; grep seul ailleurs ; NON LUS : l.1-337, §1-2, §4 (hors fenêtres), §5, §6-7.2 (hors
  fenêtres), §9-10, §12.3-12.5, §14-15, §16, §18-22. ADR-008 : lus l.86-122, 409-473, 851-923 ; NON LUS : Contexte, Décision §§2-4 et §7 avec amendements
  (l.123-408, 474-850), Alternatives, Références. Catalogue : l.75-200, lignes IDE-03 (l.252) et ETAT-07 (l.286) ; NON LU : l.1-74 et fiches l.202-313 hors ces
  deux lignes. Pas de relecture des dispositions §12.3 « état de l'implémentation » au-delà des fenêtres citées.
reviewer: "à désigner : relecteur indépendant, distinct du producteur (Claude Sonnet 5.5)"
artifacts: "n/a : aucun artefact hors Git ; le script de contrôle est jetable (scratchpad) et sa sortie est reproduite au §9"
---

# AUD-07 : frontière Astra, ce que le cycle de vie des certificats expose à la négociation v5

**Conventions.** `[ID]` renvoie à `anchors.yaml` (lignes relatives à la baseline ; fichiers `formal/*` à la tête). `R` = ROTATION-CERTIFICATS, `V` = NEGOCIATION-DE-CLE-V5,
`A` = ADR-008, `C` = catalogue. `NS` = « non spécifié ». Marques : **N** normatif, **I** « état de l'implémentation » (R §12.3, daté du 30 août 2026), **L** « limite connue ».
Les dispositions I et L sont rapportées comme telles, jamais comme garanties. Contrat visé : `IFC-02` [F-IFC02][F-IFC02b] ; question `Q-07` [F-Q07] ; critère de circularité [F-ACC-CIRC].
Un fait central : la v5 consulte l'état de confiance **sans modifier ses messages** pendant une rotation [R-TU-NOEXP] ; Astra n'est jamais un participant des messages de négociation.

## 1. État de confiance visible par la négociation, par acteur

| Acteur | Objet et champs | Écrit par | Persisté | Lu pendant une négociation | Sources |
| --- | --- | --- | --- | --- | --- |
| Gateway (Helios) | Identité servie : leaf TLS (auto-signée, épinglée) + leaf PQ, slots actif/suivant ; marqueurs `published`, `promoted` | Astra installe et publie ; la maintenance `heliosd` promeut | Slot (coffre) actif + slot suivant ; écriture atomique puis synchronisée | Réponse signée et commit signé par la leaf servie ; empreinte de la requête comparée à « l'identité effectivement servie » | [R-SM-STAGED][R-SM-STARTUP][R-SM-PROMO][R-PERSIST][V-S4-SERVED][R-LIM-TLS] |
| Gateway | Identité chargée **une fois au démarrage** ; le slot suivant n'est choisi qu'après `activation_at` et si `published` est durable | Démarrage de `heliosd` | n/a | Constante entre deux démarrages | [R-SM-RESTART][V-LOADONCE][R-SM-STARTUP] |
| Gateway / admission | `ClientCertificateState` par clé WireGuard : `active`, `pending`, `next` (= `next_committed`), `activation_at`, `retire_active_at` ; génération = `generation`, `ca_tls_epoch`, empreintes TLS+PQ, `not_before`, `not_after` | Helios (`pending_grant`, commit → `next_committed`, purge, promotion) | « Admission » ; état et compteur écrits atomiquement puis synchronisés (le texte lu ne nomme pas le fichier) | mTLS : empreinte TLS → unique pair admis ; requête : étapes 5 et 8 | [R-CL-STRUCT][R-CL-OWNER][R-CL-NEXT][R-PERSIST][V-TLS-CL2][V-CHAL-FP][V-S4-PEER][V-S4-ADMIT] |
| Gateway | Ancres : `CA-PQ` (courante, suivante), `CA-TLS` (deux au plus) | Transition signée par l'ancienne CA ; CaTransition double signature | NS (texte lu) ; **I** : chargées au démarrage du listener, ajout ou retrait de racine exige un redémarrage | Étape 7 (leaf PQ client signée par `CA-PQ`) ; chaîne TLS client sous `CA-TLS` active ou suivante | [R-CA-OVERLAP][R-DEC-CATLS][V-S4-CAPQ][V-TLS-CL][R-IMPL-ANCHORS3][R-IMPL-ANCHORS] |
| Gateway | Révocations : `revocation_epoch` par identité WireGuard, empreintes retirées, tombstones jusqu'à la fin de validité signée | Helios, sur décision signée relayée par Astra [R-011-REPLAY], ou `peer remove` | Compteur persisté avec les empreintes retirées | Étapes de la requête : NS (aucune étape ne nomme ce compteur) ; seule la génération runtime du pair est testée (CAS) | [R-CNT-REV][R-REV-COUNTER][R-REV-TOMB][V-SER3][V-PRIO1] |
| Gateway | Génération runtime `u64` par pair, slot PSK (`empty`, `configured_static`, `committed`, `preparing`, `revoked`) | Négociation, `peer remove`, hot-reload, échéance, `release` | **Non** : un redémarrage vide les slots et annule les transactions | Réservation ; compare-and-swap sur toute écriture backend | [V-GEN][V-GEN-RESTART][V-SER][V-SER3] |
| Orion (profil) | `GatewayCertificateState` : `ca_epoch`, `current/next_ca_public_key`, `active/next_gateway_identity_epoch`, `gateway_decision_epoch`, leafs TLS et PQ complètes + empreintes, `activation_at`, `retire_active_at` | Orion, par import ou mise à jour de confiance (une seule écriture atomique) | Bloc public du profil | Étape 7 : « autorisation de son empreinte dans l'état actif/suivant du profil » | [R-GW-STATE][R-GW-STATE-FP][R-GW-TWO][R-GW-EPOCH][R-GW-RETIRE][V-S7-ORION2][R-TU-ATOMIC] |
| Orion | Ancre `CA-PQ` + `trust_domain_id`, confirmés hors bande | Opérateur, à l'enrôlement | Stockage protégé du profil | Chaîne de la leaf gateway sous la `CA-PQ` épinglée | [R-ANCHOR-OOB][V-S7-ORION][C-HYP10] |
| Orion | Génération cliente : candidat `pending_commit`, `next` activable après le succès du commit Helios ; clés privées scellées ; sélecteur local de service | Orion | Protégé localement ; **I** : promotions échues appliquées avant chaque négociation | Choix de la leaf TLS+PQ présentée ; connexion refusée localement avant `activation_at` (I) | [R-REC-ORION][R-COMMIT-ORION][R-RB-ORION][R-IMPL-ORION][R-IMPL-ORION2] |
| Orion | Marqueur `next_observed` : commit v5 signé par la nouvelle leaf PQ + handshake WireGuard réussi | Orion | NS | Non lu par la négociation ; n'autorise pas la suppression de l'ancienne avant `not_after` | [R-SM-OBSERVED] |
| Astra | Registre (domaines, certificats, générations, révocations), `AstraIssuerState`, statut `(astra_service_key_epoch, status_epoch)` | Astra | Registre local, co-implanté : une panne disque de la gateway emporte Helios, Astra et son registre [R-LIM-COLOC] | **Jamais** pendant la négociation : la gateway ne détient pas la clé de service et « ne fabrique aucune fraîcheur » ; Astra « ne décide rien de l'admission » | [A-REGISTRY][R-TU-NOSTATUS][R-011-AUTH][A-GW-AUTH][R-LIM-BACKUP] |
| Opérateur | Confirmation hors bande de l'empreinte `CA-PQ` ; invitation `allow_readmission` ; approbations YubiKey | Opérateur | Hors protocole | Aucune lecture en négociation | [R-ANCHOR-OOB][R-COMPROM-CL][C-HYP10] |

## 2. Étapes visibles et leur ordre (décision, diffusion, réception, persistance, activation, retrait)

« Atomique vs négociation » : la réponse n'est `cité` que si une clause traite explicitement l'interaction avec une transaction v5 ; sinon `NS`.

| Scénario | Étape (acteur, déclencheur) | Durabilité exigée avant l'étape suivante | Observable par un pair distant | Atomique vs négociation en cours |
| --- | --- | --- | --- | --- |
| Renouvellement gateway | 1 Décision : campagne Astra liée aux empreintes actives, approbation YubiKey, leaf PQ émise sous `CA-PQ`, `GatewayIdentityTransition` signée (opérateur) | Clé générée et scellée sur la gateway avant la demande ; « une étape ne peut être inversée avec la suivante » | Rien | NS [R-ORD-GW1][R-ORD-GW3][R-ORD-GW4][R-ORD-NOINVERT] |
| idem | 2 `staged` : installation et synchronisation de clé, certificats, transition ; identité servie inchangée | Écriture synchronisée ; avortement signé encore permis (époque consommée) | Rien (aucun octet distribué) | NS ; l'identité servie ne change pas [R-ORD-GW5][R-SM-STAGED][R-SM-ABORT] |
| idem | 3 Diffusion : `published` persisté **avant** le premier octet vers Orion ou un document hors ligne | `published` irréversible, même si l'envoi échoue ; plus d'avortement ordinaire | La transition signée (via mise à jour de confiance dans le tunnel) | NS [R-SM-PUBLISH-FIRST][R-ORD-GW6][R-SM-NOABORT] |
| idem | 4 Réception et persistance par Orion : publication des slots de confiance suivants en **une** écriture atomique ; tombstone d'avortement persisté avant l'époque suivante | Écriture atomique ; transaction refusée si le snapshot vivant a changé ou si l'instant d'activation est atteint avant le commit | Aucun, jusqu'à usage de la nouvelle leaf | Atomique vis-à-vis du magasin de confiance [R-TU-ATOMIC][R-SM-TOMB] ; vis-à-vis d'une négociation : NS |
| idem | 5 Activation : redémarrage de `heliosd` à `activation_at` (opérateur ; rien ne le fait à sa place) | `published` durable et `activation_at` dépassé au démarrage | La nouvelle leaf TLS (mTLS) et PQ (réponse) | **Non atomique, interrompt** : un redémarrage vide les slots et annule toutes les transactions ; instant du redémarrage non garanti [V-GEN-RESTART][R-ORD-GW7][R-SM-STARTUP][R-LIM-RESTART][R-IMPL-NODAEMON] |
| idem | 6 Rollback de service (optionnel, pendant `overlap`) : décision CA-PQ approuvée | Aucun compteur modifié ; échéance au plus `not_after` | L'ancienne leaf de nouveau servie | NS ; **I** : bascule = redémarrage [R-ORD-GW8][R-RB-SERVICE][R-IMPL-GWRESTART] |
| idem | 7 Retrait : à `not_after`, `promoted` persisté d'abord, nouveau slot composé, coffre remplacé atomiquement, ancien supprimé ; Orion garde l'ancien pin jusque-là | Marqueur de promotion conservé jusqu'à fin de séquence (rejouable sans réactiver l'ancienne) | Plus que la nouvelle leaf | Promotion rejouable [R-SM-PROMO] ; vis-à-vis d'une négociation : NS [R-ORD-GW9][R-ORD-GW-OLDPIN] |
| Rotation cliente | 1 Décision : automatique à 80 % exact de la validité, `active + 1`, clés candidates scellées | Clés candidates scellées dans Orion | Demande dans WireGuard seulement | NS [R-RENEW-80][R-DEC-RENEW][R-RENEW-NONEXT] |
| idem | 2 Diffusion Astra → Helios (veth) puis `pending_grant` Helios ; reçu signé par la leaf gateway active | Écriture atomique + `fsync` fichier et répertoire **avant** le reçu ; aucun slot `next` créé | Reçu (Astra, Orion via Helios) | NS ; `pending` et `next` jamais simultanés [R-ORD-CL5][R-ORD-CL6][R-REC-RECEIPT][R-CL-PENDNEXT] |
| idem | 3 Réception du grant par Orion : vérification complète puis `pending_commit` | Persisté avant l'envoi du commit ; non présentable avant le commit | Rien | NS [R-ORD-CL7][R-REC-ORION][R-REC-NOPRESENT] |
| idem | 4 Commit (Orion, deux signatures) dans WireGuard ; Helios, sous « le même sérialiseur que la révocation et la purge », lit l'horloge une fois, exige `committed_at < stage_expires_at` et `now < stage_expires_at`, crée `next_committed` | Synchronisé avant la réponse idempotente ; Orion n'active qu'après ce succès | Réponse de commit | Atomique pour l'état client ; identité du sérialiseur avec celui des négociations : NS (E-01) [R-COMMIT-SERIAL][R-COMMIT-CLOCK][R-COMMIT-NEXT][R-COMMIT-ORION] |
| idem | 5 Purge à `stage_expires_at` (lease 24 h au plus) sans commit ; `revoked` domine | État vide persisté sous verrou avant notification d'Astra | Plus de stage valable ; `active + 1` redemandable | NS [R-PURGE][R-PURGE-REVOKED][R-DEC-STAGE] |
| idem | 6 Activation : Orion bascule à `activation_at` ; la gateway admet `next` à partir de cet instant et l'ancienne jusqu'à `not_after` | Générations déjà `next_committed` des deux côtés | mTLS + PQ de la nouvelle génération | NS [R-ORD-CL9][R-ACTIV][R-ACTIV2] |
| idem | 7 Retrait : les deux bouts retirent l'ancienne à `not_after` | n/a | Seule la génération promue | NS [R-ORD-CL10][R-CL-NEXT] |
| Rotation de CA | 1-3 Décision : campagne `trust_authorities` (deux approbations), `CaTransition` signée par les deux CA, générations consécutives | Transition **publiée durablement** par Astra | Rien | NS [R-ORD-CA1][R-ORD-CA3][R-ORD-CA4][R-CA-TRANS] |
| idem | 4-5 Diffusion aux gateways et clients **avant** toute leaf sous la nouvelle CA ; 6 préparation puis activation des leafs dans leur transition propre ; 7 promotion de la CA à `not_after` | Distribution avant émission ; clé privée de l'ancienne CA détruite après la fin de fenêtre et publication durable [R-CA-DESTROY] | Deux ancres admises en chevauchement | NS [R-ORD-CA5][R-ORD-CA6][R-ORD-CA7][R-CA-OVERLAP][R-CA-OVERLAP2] |
| Révocation urgente | Décision : objet signé par la CA fiable, `revocation_epoch + 1`, `effective_at` ; client : `peer remove` d'abord, sans attendre Astra ni signature | Compteur persisté avec les empreintes retirées | Après retrait : « la connexion échoue fermement » sans remplacement vérifié ; coupe au handshake suivant (client) | Gateway : effets « atomiques avec l'avancement de `revocation_epoch` » ; client : une seule étape avec l'effacement du cache PSK [R-REV-EFFECT][R-REV-COUNTER][R-REV-FAILCLOSED][R-011-PEERREMOVE][R-SM-REV-ATOMIC][V-REVOKE-ATOMIC][V-PEERREMOVE-FAST] |
| idem | Diffusion : Astra publie « immédiatement » ; relais rejoué jusqu'à accusé de la gateway ; Orion doit être atteint par un canal infalsifiable | Aucune garantie d'instant pour un client isolé (L) | Gel possible par une gateway compromise | Sérialisée avec un staging concurrent : la révocation gagne ou retire les deux générations [R-REV-ASTRA][R-011-REPLAY][R-REV-FRESH][R-REV-NOINSTANT][R-REV-STAGERACE] |
| Expiration, récupération | Leaf expirée : refusée par mTLS et QUIC, preuve historique seulement. Récupération : ancienne clé + YubiKey, `CA-PQ` autorise, Helios `pending_grant` + reçu, grant, commit relayé par Astra | `activation_at` = instant de la cérémonie ; le commit rend la génération « immédiatement utilisable » | Aucune étape de négociation avant le commit ; Orion négocie le PSK ensuite | NS ; rejeu du commit : mémoire d'Astra et d'Orion, ni persistant ni après échéance (L) [R-EXPIRED][R-REC-REFUSE][R-REC-ACTIVATE][R-ACTIV2][R-ORD-REC9][R-ORD-REC-EXP][R-REC-REPLAY] |

## 3. Fenêtres de chevauchement

| Famille | Bornes temporelles et de génération (valeurs exactes) | Paires admises | Interdiction explicite des paires mixtes ou d'une union | Session ouverte sous l'ancien état |
| --- | --- | --- | --- | --- |
| Toute transition ordinaire | `not_before < activation_at < not_after` ; chevauchement `not_after - activation_at` > 0 et ≤ `2_592_000` s (30 j) ; nouveau valide à `activation_at` et au-delà de `not_after` ; ancien valide au moins jusqu'à `activation_at`, sans prolongation ; une seule lecture d'horloge par validation [R-DEC-WIN][R-WIN-LEN][R-WIN-VALID-OLD][R-WIN-NOEXT][R-CLOCK-ONE] | n/a | n/a | n/a |
| Leaf gateway (TLS et PQ) | Décision `gateway_decision_epoch + 1` (champ filaire = époque **candidate**) ; trous possibles dans les époques des leafs ; Orion accepte au plus 2 leafs TLS et 2 leafs PQ ; `retire_active_at` = `not_after` de la transition [R-GW-WIRE-EPOCH][R-GW-TWO][R-GW-RETIRE] | Champs `next_*` « tous cohérents avec le même objet de transition » ; une transition remplace TLS, PQ ou les deux atomiquement ; requête : « la leaf PQ exactement utilisée », active ou suivante [R-NEXT-DEF][R-DEC-GWTLS][R-WIRE] | **NS** : aucune clause lue n'interdit ni n'autorise (TLS actif, PQ suivant) côté gateway ; la v5 dit « au plus une leaf gateway active et une suivante » [V-PQ-PIN] (E-03) | `overlap` : Orion accepte les deux ; la gateway sert la nouvelle mais « peut redémarrer temporairement sur l'ancienne » [R-SM-OVERLAP][R-SM-OVERLAP2] |
| Génération cliente | Génération exactement `active + 1` ; la gateway admet `next_committed` à partir de `activation_at`, l'ancienne jusqu'à `not_after` ; empreintes uniques dans toute la table [R-SEQ][R-ACTIV][R-ACTIV2][R-CL-UNIQUE] | (TLS `N`, PQ `N`) et (TLS `N+1`, PQ `N+1`) ; génération indivisible [R-CL-GEN][R-CL-MIXED-SAME] | **Oui, côté client** : « les couples TLS `N` / PQ `N+1` et TLS `N+1` / PQ `N` sont refusés » ; pas d'ensembles TLS et PQ indépendants (donc pas d'union) [R-CL-MIXED] | Voir ci-dessous |
| `CA-PQ` | Deux ancres exactement, `next_ca_epoch` = actuelle + 1 ; leafs sous la nouvelle CA préparées, activées à partir de `activation_at` ; anciennes vérifiables jusqu'à `not_after` [R-CA-OVERLAP][R-CA-OVERLAP2] | Appariement CA par leaf : NS | NS ; la génération cliente porte `ca_tls_epoch` mais aucun champ d'époque `CA-PQ` [R-CL-STRUCT] (E-13) | Voir ci-dessous |
| `CA-TLS` cliente | Deux ancres au plus, transition autorisée par `CA-PQ` avant toute nouvelle leaf mTLS [R-DEC-CATLS] | n/a | NS | n/a |
| Rollback de service | Seulement pendant `overlap`, au plus `not_after`, sans modifier compteur ni slot suivant ; refusé dans `active`, `promoted`, `expired`, `revoked` ; Orion : sélection locale entre générations déjà autorisées [R-RB-SERVICE][R-RB-STATES][R-RB-ORION] | Les deux générations déjà acceptées | NS | n/a |
| Récupération expirée | `activation_at` = instant de la cérémonie ; requête valable 5 min au plus [R-REC-ACTIVATE][R-REC-5MIN] | Génération `active + 1` seulement | NS | La leaf expirée ne franchit aucune étape de négociation [R-ORD-REC-EXP] |

**Session ouverte sous l'ancien état.** (1) La connexion QUIC dure au plus 90 s après Retry (non renouvelable) [V-T-ABS] ; le mTLS est refait à chaque connexion, sans reprise ni 0-RTT [V-NO-RESUME]. (2) Un PSK `ml_kem` commité dure 24 h au plus [V-T-PSK] et est retiré « dans les cas suivants, et seulement ceux-là » : `release`, remplacement, `peer remove`, vieillissement du handshake (300 s), échéance, redémarrage [V-PSK-LIST][V-PSK-LIST2][V-PSK-PEERREMOVE][V-PSK-AGING][V-PSK-RESTART]. Expiration, remplacement ou promotion d'une génération de certificat n'y figurent pas ; le texte ne dit rien du sort du slot à `not_after` (NS, E-05). (3) La rotation de l'identité cliente est un déclencheur de renégociation côté Orion, pas une règle de retrait [V-RENEG-EVT].

Valeurs numériques utiles : renouvellement `renewal_at = not_before + floor(lifetime * 80 / 100)`, alertes à 90 % et 95 % sans effet sur validité ni chevauchement [R-RENEW-80][R-RENEW-ALERTS] ; lease de stage ≤ 24 h [R-DEC-STAGE] ; marge de révocation sous clé sortante 3600 s [R-011-MARGIN] ; validité d'un certificat PQ ≤ 825 jours [V-PQ-LIFE] ; dérive ±30 s [V-T-DRIFT] ; challenge 45 s [V-T-CHAL] ; confirmation dans `[1, 45]` s et `psk_lifetime_secs = 86400` [V-PSK-86400] ; seuils de handshake 150 s et 300 s [V-T-HS][V-T-HS2].

## 4. Points de réévaluation (Q-07)

Valeurs : `exigé (clause)`, `interdit/figé (clause)`, `non spécifié`. Les clauses I sont signalées en remarque et ne comptent pas comme `exigé`.

| # | Instant de la négociation v5 | Acteur et aspect relu | Valeur | Remarque |
| --- | --- | --- | --- | --- |
| P01 | Ouverture QUIC/mTLS | Gateway : validité et admission courantes du certificat client ; empreinte TLS résolue vers son unique pair admis (génération active ou suivante) | exigé ([V-NO-RESUME2][V-TLS-CL2][V-CHAL-FP2]) | Ancre `CA-TLS` active ou suivante [V-TLS-CL] |
| P02 | Ouverture QUIC/mTLS | Reprise de session TLS, 0-RTT, identité héritée d'un ticket | interdit/figé ([V-NO-RESUME]) | |
| P03 | Ouverture QUIC/mTLS | Orion : leaf TLS gateway contre le pin du profil ; instant de lecture et bornage par `activation_at` du pin suivant | non spécifié | Le pin est exigé [V-TLS-GW] ; l'instant et la fenêtre ne sont pas dits (E-02) |
| P04 | Challenge | Gateway : empreinte inconnue refusée avant émission du challenge | exigé ([V-CHAL-FP]) | Validité du challenge 45 s [V-T-CHAL] |
| P05 | Validation de la requête | Gateway : leaf PQ gateway visée égale à l'identité servie ; clé du pair lié par l'empreinte TLS ; leaf PQ client signée par `CA-PQ` ; empreinte PQ admise pour le pair | exigé ([V-S4-GWFP][V-S4-PEER][V-S4-CAPQ][V-S4-ADMIT]) | Dans l'ordre imposé [V-S4-ORDER] |
| P06 | Validation de la requête | Gateway : TLS et PQ de la **même** génération admise | non spécifié | La liste d'étapes ne le répète pas ; la règle est en R [R-CL-MIXED] ; c'est le contenu d'`IDE-03` [C-IDE03] (E-04) |
| P07 | Validation de la requête | Gateway : période de validité de la leaf PQ client | non spécifié | Définie pour « la vérification du certificat » [V-PQ-VERIF] mais non listée aux étapes 7-8 |
| P08 | Validation de la requête | Gateway : statut de révocation de la leaf PQ (compteur de révocation) | non spécifié | Seule la génération runtime est testée [V-SER3] |
| P09 | Validation de la requête | Réservation de la génération, consommation du challenge, sous le même sérialiseur | exigé ([V-S4-SER][V-S4-SER2]) | Génération runtime, pas génération de certificat (E-08) |
| P10 | Réponse (étape 7) | Orion : chaîne leaf PQ gateway sous la `CA-PQ` épinglée ; empreinte dans l'état actif/suivant du profil | exigé ([V-S7-ORION][V-S7-ORION2]) | Quel état si le profil change entre ouverture et réponse : non dit |
| P11 | Pose gateway | Identité gateway servie pendant la transaction | interdit/figé ([V-LOADONCE][R-SM-RESTART]) | Chargée une fois au démarrage ; un redémarrage annule la transaction [V-GEN-RESTART] |
| P12 | Pose gateway | Révocation d'admission (`peer remove`) avant la pose | exigé ([V-SER3][V-PRIO1]) | CAS sur la génération réservée ; priorité 1 |
| P13 | Pose gateway | Expiration, remplacement ou promotion de la génération cliente avant la pose | non spécifié | Ces événements ne figurent pas parmi les opérations passant par le sérialiseur du pair [V-SER2] |
| P14 | Confirmation (gateway) | `peer remove` : génération toujours courante, rollback seulement si encore `preparing` | exigé ([V-C-STEP1][V-PRIO5]) | |
| P15 | Confirmation (gateway) | Validité, génération ou révocation (hors `peer remove`) du certificat client | non spécifié | Étape 2 : signature, challenge, transaction [V-C-STEP2] |
| P16 | Confirmation (Orion, envoi) | Relecture de l'état de confiance gateway | non spécifié | Envoyée « seulement après un handshake réussi » [V-CONFIRM] |
| P17 | Commit (gateway) | Après signature du commit : rollback sur échec | interdit/figé ([V-C-POSTSIG]) | `peer remove` domine toujours [V-PRIO1b] |
| P18 | Commit (gateway) | Relecture de l'état de confiance avant la signature | non spécifié | Étapes 1 à 5 sans relecture nommée [V-C-STEP1][V-C-STEP5] |
| P19 | Commit (Orion, vérification) | État de confiance gateway au moment de la vérification de signature | non spécifié | [V-COMMIT-CL] |
| P20 | Release dans le tunnel | VIP → pair admis ; empreinte PQ admise ; signature ; propriétaire courant | exigé ([V-REL-VIP][V-REL-CERT][V-REL-OWNER]) | Génération (active ou suivante) et période de validité : non dites |
| P21 | Renouvellement dans le tunnel | Transaction complète rejouée ; pair de la VIP = pair résolu par mTLS « depuis l'état de confiance » | exigé ([V-REN-SAME][V-REN-CLASS][V-REN-CLASS2]) | Recouvre P01 à P19 |
| P22 | Slot `committed` entre deux négociations | Retrait du slot par expiration, remplacement ou promotion de certificat | interdit/figé ([V-PSK-LIST]) | Liste fermée de causes ; c'est une lecture littérale, pas une garantie de sûreté |
| P23 | Avant chaque négociation (Orion) | Application des promotions locales échues | non spécifié | **I** seulement : [R-IMPL-ORION][R-IMPL-ORION2] ; absent de l'ordre normatif [R-ORD-CL9] |
| P24 | Résolution mTLS (gateway) | Bornage par l'horloge « à chaque requête » | non spécifié | **I** seulement : [R-IMPL-ANCHORS2] |

Décompte : exigé 9 (P01, P04, P05, P09, P10, P12, P14, P20, P21) ; interdit/figé 4 (P02, P11, P17, P22) ; non spécifié 11 (P03, P06, P07, P08, P13, P15, P16, P18, P19, P23, P24). Total 24.

## 5. Garanties qu'IFC-02 peut importer, et ce qu'il ne peut pas supposer

Colonne « Circularité » : `OK` = énoncé sur l'état fourni ou sur la couche Astra, ne reprenant ni `IDE-03` ni `ETAT-07` [F-ACC-CIRC].

| ID | Énoncé | Clauses | Conditions (horloge, durabilité, canal, ancre) | HYP | Circularité |
| --- | --- | --- | --- | --- | --- |
| G-A01 | Les décisions sont strictement séquentielles (`current + 1` ; égal = rejeu idempotent si octets identiques, inférieur = rollback, supérieur = saut refusé) ; l'état et le compteur sont écrits atomiquement et synchronisés **avant** qu'une leaf soit acceptée ou servie ; une erreur d'écriture laisse l'état précédent | [R-SEQ][R-SEQ-ROLLBACK][R-PERSIST][R-DEC-ANTIRB] | Stockage conforme ; pas de restauration d'instantané (N-A12) | HYP-05, HYP-11 | OK |
| G-A02 | Une époque de décision annulée est consommée et jamais réutilisée ; le champ filaire nomme l'époque candidate | [R-CURRENT][R-GW-EPOCH][R-GW-WIRE-EPOCH] | Idem G-A01 | HYP-05 | OK |
| G-A03 | État gateway du profil borné : actif + suivant, jamais davantage ; `next_*` cohérents avec un seul objet de transition | [R-DEC-PROFILE][R-GW-TWO][R-NEXT-DEF] | Profil intact | HYP-11 | OK |
| G-A04 | État client borné : `active`, `pending` XOR `next`, `next` = `next_committed` ; une génération associe exactement une empreinte TLS et une PQ ; empreintes uniques dans toute la table | [R-CL-GEN][R-CL-STRUCT][R-CL-NEXT][R-CL-PENDNEXT][R-CL-UNIQUE][V-TLS-UNIQUE] | Admission intacte ; HYP-12 pour l'unicité d'empreinte | HYP-12, HYP-11 | OK : forme de la table, pas refus du mélange par la négociation (cf. C-02) |
| G-A05 | Fenêtre : `not_before < activation_at < not_after`, chevauchement ≤ 2_592_000 s ; ancien valide jusqu'à `activation_at`, nouveau au-delà de `not_after` ; aucune prolongation de validité | [R-DEC-WIN][R-WIN-LEN][R-WIN-VALID-OLD][R-WIN-NOEXT] | Objet installé ; une lecture d'horloge par validation, horloge invalide = échec | HYP-15 | OK |
| G-A06 | Après promotion, l'ancienne empreinte n'est pas réactivée par un recul d'horloge ; l'ancienne leaf et sa clé ne sont pas réintroduites ; une restauration qui les ramènerait « échoue avant toute écriture » | [R-CLOCKBACK][R-RB-PROMOTED] | Compteur persistant intact ; hors instantané complet restauré | HYP-05, HYP-15 | OK |
| G-A07 | Gateway : `published` est persisté avant le premier octet distribué ; la gateway ne sert jamais une leaf dont la transition n'est pas publiée ; Orion ne supprime pas l'ancien pin avant la fin du chevauchement ; pas d'avortement après `published` | [R-SM-PUBLISH-FIRST][R-ORD-NOINVERT][R-ORD-GW-OLDPIN][R-SM-NOABORT] | Astra et hôte non compromis (N-A02) ; HYP-05 | HYP-05, HYP-11 | OK |
| G-A08 | L'identité gateway servie est constante entre deux démarrages ; au démarrage le slot suivant n'est choisi qu'après `activation_at` et si `published` est durable | [R-SM-RESTART][V-LOADONCE][R-SM-STARTUP] | Processus non redémarré ; instant du redémarrage non garanti (N-A05) | HYP-11 | OK |
| G-A09 | Client : `next` n'existe qu'après le commit Helios (deux signatures, `now < stage_expires_at`, une lecture d'horloge, synchronisation) ; lease ≤ 24 h ; purge atomique ; `revoked` domine commit et purge | [R-COMMIT-SERIAL][R-COMMIT-CLOCK][R-COMMIT-NEXT][R-PURGE][R-PURGE-REVOKED][R-DEC-STAGE] | Commit reçu de la source WireGuard exacte du pair [R-COMMIT-SRC] ; horloge Helios | HYP-05, HYP-15 | OK |
| G-A10 | Révocation : à `effective_at` l'empreinte nommée est retirée même en `staged`, `overlap` ou rollback de service ; compteur indépendant des générations, persisté avec les empreintes ; empreinte mémorisée jusqu'à la fin de sa validité signée ; `revoked` terminal, seule une réadmission explicite le lève ; refus sans éviction si tombstones pleins | [R-REV-EFFECT][R-REV-DOMINATES][R-REV-COUNTER][R-REV-TOMB][R-REV-TERMINAL] | `effective_at` immédiat uniquement (N-A03) ; décision parvenue au détenteur (N-A01) ; ancre intacte | HYP-02, HYP-12 | OK |
| G-A11 | Révocation gateway par génération : atteint l'active, identité entière `revoked` ; atteint la suivante seule, candidat retiré avec tombstone ; les deux, l'active gagne ; effets atomiques avec `revocation_epoch` | [R-SM-REV-RULE][R-SM-REV-NEXT][R-SM-REV-ATOMIC] | Idem G-A10 | HYP-05 | OK |
| G-A12 | Client compromis : `peer remove` domine tout état `next` ; le retrait d'admission n'attend ni Astra, ni le coffre, ni la signature | [R-COMPROM-CL][R-011-PEERREMOVE] | Canal Orion → gateway disponible (HYP-16) | HYP-16 | OK : énoncé sur le chemin opérateur, pas sur l'effet PSK (ETAT-07) |
| G-A13 | Un statut Astra ne rend jamais acceptable une leaf hors de sa période ; une leaf expirée n'est qu'une preuve historique de récupération ; elle « ne franchit aucune étape de négociation » | [A-EXPIRED][R-DEC-EXPIRED][R-ORD-REC-EXP] | Horloge locale | HYP-15 | OK : borne la couche Astra ; le refus effectif à mTLS reste hors IFC-02 |
| G-A14 | Récupération : refusée si pair absent ou `revoked`, ou génération plus récente ; la nouvelle génération n'est utilisable qu'après le commit Helios ; `activation_at` = instant de la cérémonie | [R-REC-REFUSE][R-REC-ACTIVATE][R-ACTIV2][R-ORD-REC9] | Ancienne clé privée + YubiKey (N-A16) | HYP-02 | OK |
| G-A15 | Ancres : une mise à jour ne peut apporter à la fois une CA inconnue et la signature qui la rend fiable (sauf `CaTransition`, double signature, générations consécutives) ; au plus deux ancres en chevauchement | [R-ANCHOR-NOUNK][R-CA-TRANS][R-CA-OVERLAP][R-DEC-CATLS] | `CA-PQ` non compromise (N-A14) ; confirmation hors bande honnête | HYP-02, HYP-10 | OK |
| G-A16 | Identité gateway stable : clé WireGuard, `server_name`, `trust_domain_id` ; un objet divergent est refusé avant toute écriture | [R-GW-FIELDS][R-DEC-GWID] | Profil intact | HYP-11 | OK |
| G-A17 | La gateway reste l'autorité d'admission ; Astra ne décide rien de l'admission | [R-011-AUTH][A-GW-AUTH] | Co-implantation honnête (N-A02) | HYP-11 | OK |

**Énoncés écartés pour circularité** (ils sont l'obligation, pas une entrée). C-01 : « Helios accepte la requête seulement si l'empreinte est autorisée à l'instant courant et égale à la leaf servie » [R-WIRE2] = `IDE-03` côté Orion/gateway [C-IDE03b]. C-02 : refus des couples mixtes TLS `N` / PQ `N+1` [R-CL-MIXED] = `IDE-03` côté gateway [C-IDE03]. C-03 : sérialisation, compare-and-swap, priorité de `peer remove`, effacement atomique du cache PSK [V-SER3][V-PRIO1][V-REVOKE-ATOMIC] = `ETAT-07` [C-ETAT07]. IFC-02 fournit les paires admises et le compteur ; il ne garantit pas que la négociation les respecte.

| ID | Non-garantie | Clauses | Statut |
| --- | --- | --- | --- |
| N-A01 | Aucune révocation instantanée pour un client isolé ; une gateway compromise peut retenir statut et objet (gel) ; la v5 « échoue fermement après les échéances » sans prétendre avoir reçu une révocation absente | [R-REV-NOINSTANT][R-LIM-FRESH][R-LIM-FRESH2][A-FREEZE] | L |
| N-A02 | Astra co-implantée n'est pas un canal de fraîcheur indépendant ; `root` sur l'hôte peut voler ou employer la clé d'émission ; la disponibilité d'Astra est liée à celle de la gateway | [R-LIM-ROOT][R-LIM-FRESH][R-LIM-BACKUP] | L |
| N-A03 | Révocation à effet futur : l'objet l'autorise (`effective_at` « futur explicite ») mais Astra la refuse et le gestionnaire du canal privé l'appliquerait immédiatement | [R-REV-FIELD][R-REV-LIMIT][R-REV-LIMIT2] | L actuelle |
| N-A04 | Aucun statut Astra, CRL ni OCSP dans la négociation ; la gateway ne détient aucune clé de service | [V-NOCRL][V-OOS-CRL][R-TU-NOSTATUS] | Hors périmètre |
| N-A05 | L'instant de bascule de l'identité gateway n'est pas garanti : redémarrage opérateur, « rien ne redémarre le démon à la place de l'opérateur » | [R-LIM-RESTART][R-IMPL-NODAEMON][R-SM-OVERLAP2] | L, I |
| N-A06 | Pas de synchronisation d'horloge entre Orion et gateway pour les bornes de certificat (le texte lu donne ±30 s pour l'horodatage de requête [V-TIMESTAMP] ; aucune borne pour les comparaisons de validité de certificat n'y figure) | [V-T-DRIFT][R-CLOCK-ONE][C-HYP15] | NS |
| N-A07 | Sort d'un PSK commité quand sa génération expire, est remplacée ou retirée à `not_after` | [V-PSK-LIST][R-ORD-CL10] | NS (E-05) |
| N-A08 | Sort d'une transaction en vol à chaque transition : seuls le redémarrage et `peer remove` sont traités | [V-GEN-RESTART][V-PRIO1][C-MEN07] | NS |
| N-A09 | Relecture de la confiance à la confirmation, au commit (les deux bouts) et au `release` (génération, validité) | [V-C-STEP2][V-REL-CERT][V-COMMIT-CL] | NS (P15-P19) |
| N-A10 | Appariement des leafs TLS et PQ de la gateway en chevauchement | [R-DEC-GWTLS][R-GW-TWO][V-PQ-PIN] | NS (E-03) |
| N-A11 | Effet d'une `EmergencyCertificateRevocation` cliente sur un slot PSK commité ; l'objet « sert surtout à distribuer et auditer » | [R-REV-CLIENT][R-REV-CLIENT2][V-PSK-PEERREMOVE] | NS (E-06) |
| N-A12 | Restauration d'un instantané antérieur : état et compteur sont écrits ensemble, aucun témoin extérieur n'est nommé ; la restauration « doit vérifier le dernier hash d'audit connu et refuser un fork » | [R-PERSIST][R-LIM-BACKUP2][R-GW-EPOCH] | Délégué opérateur ; Q-08 |
| N-A13 | Perte de réponse au commit : le rejeu est en mémoire, borné par l'échéance de l'opération, perdu au redémarrage d'Orion ou d'Astra | [R-REC-REPLAY][V-LOSTCOMMIT][V-NOAGREE] | L |
| N-A14 | `CA-PQ` compromise : pas de continuité automatique, réinitialisation hors bande, ré-enrôlement possible ; les affirmations sur l'ancre compromise tombent | [R-CA-COMPROM][R-LIM-CAPQ][C-CAPQ-COMPROM] | L |
| N-A15 | Un client hors ligne peut promouvoir seul à `not_after` ; Orion et gateway peuvent détenir des vérités différentes ; un client en retard peut exiger un document hors ligne | [R-SM-NOABORT][R-SM-TWOTRUTHS][R-LIM-RECOVERY] | L |
| N-A16 | Récupération : exige l'ancienne clé privée et une YubiKey ; sinon réadmission | [R-LIM-RECOVERY][R-REC-LOST-KEY] | L |
| N-A17 | Ancres du listener : ajout ou retrait automatique d'une racine exige un redémarrage du listener | [R-IMPL-ANCHORS] | I |
| N-A18 | Autorisation d'une leaf gateway suivante par Orion avant `activation_at` | [R-WIN-PREP][R-SM-OVERLAP][V-S7-ORION2] | NS (E-02) |

## 6. Non-déterminisme à laisser dans les modèles

| ID | Choix à laisser libre | MEN | Clause qui l'autorise ou ne l'exclut pas |
| --- | --- | --- | --- |
| ND-01 | Ordre diffusion / activation entre les deux bouts : Orion peut avoir persisté la décision et repartir hors ligne, puis promouvoir seul ; la gateway active après un redémarrage opérateur quelconque postérieur à `activation_at` | MEN-07 | [R-SM-NOABORT][R-ORD-GW7][R-LIM-RESTART] |
| ND-02 | Orion et gateway reçoivent des états différents (transition non reçue ; gateway revenue sur l'ancienne par rollback ou redémarrage) | MEN-07 | [R-SM-OVERLAP2][R-RB-SERVICE][R-SM-OBSERVED] |
| ND-03 | Génération présentée par Orion en chevauchement (ancienne via sélecteur local, ou nouvelle) ; l'adversaire peut proposer les quatre couples TLS/PQ, y compris mixtes ; ne pas coder le refus dans IFC-02 | MEN-07 | [R-RB-ORION][R-ACTIV][R-CL-MIXED] |
| ND-04 | Instants de bascule d'Orion et d'admission de la gateway, chacun sur son horloge, sans synchronisation supposée | MEN-07, MEN-19 | [R-ORD-CL9][R-ACTIV][C-HYP15] |
| ND-05 | Révocation concurrente à toute étape (ouverture, requête, pose, confirmation, commit, release) | MEN-06, MEN-17 | [V-PRIO1][V-SER][R-REV-STAGERACE] |
| ND-06 | Délai d'arrivée de la révocation chez Orion (gel, retard non borné) ; le client peut rester sur un état antérieur | MEN-17, MEN-28 | [R-REV-NOINSTANT][R-LIM-FRESH2] |
| ND-07 | Expiration d'une leaf, génération ou CA entre l'ouverture du canal et une mutation | MEN-06, MEN-07 | [V-NO-RESUME][V-C-STEP2] : relue au mTLS seulement ; ailleurs NS |
| ND-08 | Le PSK commité survit ou non au retrait de la génération qui l'a négocié | MEN-28, MEN-07 | [V-PSK-LIST] (liste fermée) ; silence sur la promotion |
| ND-09 | Restauration d'un ancien instantané (gateway, Orion, registre Astra) | MEN-26 | [R-LIM-BACKUP2][R-RB-PROMOTED] ; état et compteur écrits ensemble [R-PERSIST] |
| ND-10 | Perte du commit ou du reçu : Helios `next_committed` et Orion `pending_commit`, ou purge d'un seul côté | MEN-25, MEN-07 | [R-COMMIT-ORION][R-PURGE][R-REC-REPLAY] |
| ND-11 | Course entre commit, purge à `stage_expires_at` et révocation | MEN-17 | [R-COMMIT-CLOCK][R-PURGE-REVOKED] |
| ND-12 | Redémarrage de `heliosd` à tout instant (slots vidés, transactions annulées) | MEN-07, MEN-17 | [V-GEN-RESTART][R-SM-RESTART] |
| ND-13 | Rotation de `CA-PQ` : ancre qui valide une leaf cliente pendant le chevauchement ; leaf sous la nouvelle CA préparée avant `activation_at` | MEN-07 | [R-CA-OVERLAP][R-CA-OVERLAP2] |
| ND-14 | Ordre des divulgations successives de clés par rapport aux événements de confiance (expiration, révocation, remplacement) | MEN-28 | [C-MEN28][C-MEN28s] |
| ND-15 | Couple (TLS, PQ) de la gateway accepté par Orion en chevauchement | MEN-07, MEN-08 | Silence [R-GW-TWO][R-DEC-GWTLS] (E-03) |

Fixé, donc à ne pas rendre libre : la décision d'avortement n'existe qu'en `staged` avant `published` [R-SM-ABORT] ; l'effet futur d'une révocation est hors modèle (N-A03).

## 7. Écarts et ambiguïtés (sans arbitrage)

| ID | Nature | Clause A | Clause B | Tension |
| --- | --- | --- | --- | --- |
| E-01 | silence | Le commit client est traité « sous le même sérialiseur que la révocation et la purge » [R-COMMIT-SERIAL] | Le sérialiseur par clé WireGuard couvre négociation, confirmation, `release`, échéance, hot-reload, révocation, mais ni commit, purge ni promotion [V-SER][V-SER2] | Rien ne dit si c'est un seul sérialiseur ; décide si un changement de génération peut s'intercaler dans une transaction |
| E-02 | silence | La nouvelle identité « peut être servie » à partir de `activation_at` [R-WIN-OVERLAP] ; avant, elle « ne doit pas être servie » [R-WIN-PREP] | `overlap` : « Orion accepte les deux identités » [R-SM-OVERLAP] ; Orion vérifie l'état « actif/suivant du profil » [V-S7-ORION2] | Aucune clause ne dit si Orion refuse une leaf suivante avant `activation_at` ; seule la mise à jour de confiance refuse un `next` présenté trop tôt (client) [R-TU-NEXT] |
| E-03 | silence et terme non défini | Couples mixtes refusés pour la génération **cliente** [R-CL-MIXED] | Gateway : champs TLS et PQ séparés, deux leafs de chaque famille [R-GW-TWO][R-NEXT-DEF] ; la v5 parle d'« une leaf gateway active et une suivante » [V-PQ-PIN] | Aucune règle de couple pour la gateway ; « leaf gateway » ne dit pas si elle désigne TLS, PQ ou la paire |
| E-04 | silence | Génération indivisible : « une connexion mTLS reconnue sous N+1 doit présenter et utiliser le PQ de cette même génération » [R-CL-MIXED-SAME] | Les étapes 5, 7, 8 de la validation ne mentionnent pas l'appariement [V-S4-PEER][V-S4-CAPQ][V-S4-ADMIT] | Étape et acteur qui appliquent l'appariement non dits |
| E-05 | silence | Retrait du PSK « dans les cas suivants, et seulement ceux-là » [V-PSK-LIST2] | Retrait de l'ancienne génération à `not_after` par « les deux bouts » [R-ORD-CL10] | La liste fermée ne contient aucun événement de certificat ; sort du slot négocié sous la génération retirée non dit |
| E-06 | silence | `peer remove` : « une seule étape » avec l'effacement du cache PSK [V-REVOKE-ATOMIC][V-PSK-PEERREMOVE] | L'objet de révocation cliente « sert surtout à distribuer et auditer » ; la révocation « retire les deux générations » d'un staging [R-REV-CLIENT2][R-REV-STAGERACE] | Effet de l'objet signé sur le slot PSK : non dit |
| E-07 | terme non défini | « autorisée à l'instant courant » [R-WIRE2] ; « période de validité courante » [V-PQ-VERIF] | Une seule lecture d'horloge par validation d'installation [R-CLOCK-ONE] ; **I** « horloge à chaque requête » [R-IMPL-ANCHORS2] | Instant courant : par connexion, par requête, par étape ? non défini |
| E-08 | terme non défini | « génération runtime `u64` » du pair, remise à zéro au redémarrage [V-GEN][V-GEN-RESTART] | `client_identity_generation`, `gateway_decision_epoch`, `ca_epoch` : compteurs persistés [R-CNT-GW][R-CNT-CL] ; la v5 dit « génération TLS/PQ admise » [V-TLS-CL2] | Quatre sens de « génération » ; une variable IFC-02 doit les distinguer |
| E-09 | terme non défini | « Activation » : redémarrage gateway [R-ORD-GW7], bascule d'Orion [R-ORD-CL9], activation des leafs sous nouvelle CA [R-ORD-CA6], commit qui rend la génération utilisable [R-ACTIV2] | IFC-02 : « diffusion de la décision et son activation » étapes distinctes [F-IFC02b] | Au moins quatre sens ; l'activation côté admission gateway n'a pas d'événement propre |
| E-10 | contradiction | La clé privée de `CA-PQ` « reste sur le poste opérateur » [V-PQ-CAKEY] | Coffre HVLT chiffré sur la machine gateway, ouvert localement par YubiKey [R-VAULT-GW][R-PQ-TWOCA-HVLT][A-HVLT] | Lieu de la clé maîtresse : ancre « intacte » selon deux modèles de compromission |
| E-11 | contradiction | `effective_at` : « effet immédiat ou futur explicite » [R-REV-FIELD] | « Limitation actuelle » : Astra refuse le futur, le gestionnaire l'appliquerait immédiatement [R-REV-LIMIT][R-REV-LIMIT2] | Objet normatif plus large que ce qui est prévu en production |
| E-12 | terme non défini | Rollback « refusé dans `active`, `promoted`, `expired` ou `revoked` » [R-RB-STATES] | Machine d'état : `active`, `staged`, `published`, `overlap`, `promoted`, `aborted`, `revoked` [R-SM-STAGED][R-SM-REVOKED] | L'état `expired` n'est pas défini |
| E-13 | silence | `ClientCertificateGeneration` porte `ca_tls_epoch` et l'empreinte de la CA TLS [R-CL-STRUCT] | `CA-PQ` en chevauchement : deux ancres, époques indépendantes [R-CA-OVERLAP][R-CNT-CA] | Aucun champ ne lie la génération à une époque `CA-PQ` ; paire (CA-PQ `N`, CA-TLS `N+1`) non traitée |
| E-14 | silence (normatif contre **I**) | Ancres admises en chevauchement, nouvelle CA unique à `not_after` [R-CA-OVERLAP][R-CA-OVERLAP2] | **I** : ajout ou retrait de racine exige un redémarrage du listener ; Orion applique les promotions échues avant chaque négociation, absent de l'ordre normatif [R-IMPL-ANCHORS][R-IMPL-ORION][R-ORD-CL9] | L'état décrit comme implémenté précise ou limite le texte normatif sans le modifier |
| E-15 | silence | À partir de `activation_at`, « seule une génération `next_committed` peut être utilisée » [R-ACTIV] | Seule la requête de confiance est dite refuser un `next` avant `activation_at` [R-TU-NEXT] | Borne inférieure côté mTLS et requête v5 non dite ; « seule » ne dit pas si l'ancienne est exclue |
| E-16 | terme non défini | « La gateway ... doit persister la génération avant que le client ne la reçoive » [A-GW-AUTH][A-GW-AUTH2] | Helios persiste un `pending_grant`, jamais `next`, avant le grant ; `next` naît au commit [R-ORD-CL5][R-CL-OWNER] | « Persister la génération » : candidat ou `next` ? |

## 8. Constats pour Q-07 et IDE-03 (sans verdict)

1. La v5 impose la relecture de l'admission au mTLS (chaque connexion, sans reprise) et à la validation de la requête ; au pose, `peer remove` est couvert par CAS [V-NO-RESUME][V-S4-ADMIT][V-SER3]. À la confirmation, au commit et au `release`, la relecture de la validité ou de la génération est non spécifiée (P15-P20).
2. Un PSK commité (24 h) sort de l'état de confiance qui l'a négocié : la liste de retrait est fermée et ne contient aucun événement de certificat [V-PSK-LIST] (E-05).
3. L'activation gateway est un redémarrage qui annule toutes les transactions et dont l'instant n'est pas garanti ; l'identité servie est figée par processus [V-GEN-RESTART][R-LIM-RESTART].
4. Les couples mixtes sont explicitement refusés pour la seule génération cliente ; pour la gateway, silence, et la liste d'étapes v5 ne répète pas l'appariement (E-03, E-04).
5. Hors `peer remove`, aucun effet d'une révocation signée sur un slot PSK n'est spécifié, et aucune révocation instantanée n'est garantie à un client isolé (E-06, N-A01).

## 9. Contrôle des ancres

Script jetable : `/tmp/claude-1000/-workspaces-helios/4fbd9525-497e-4565-9da2-fd74aa5242c6/scratchpad/aud-07/check_anchors.py`. Il charge `anchors.yaml` (PyYAML), vérifie pour chaque ancre : `id` unique, 30 à 200 caractères, `quote` contenue dans **une** ligne physique de l'intervalle `lines`, lue par `git show fced071d8946c6a9c04ce050b06a9d36b11aafc3:<file>` (pour les fichiers `formal/*`, absents de la baseline, `git show HEAD:<file>` à la tête 83a0221e). Il vérifie aussi que chaque `[ID]` cité ici existe et que chaque ancre est citée.

```text
$ cd /workspaces/helios-worktrees/aud-07 && python3 -I <scratchpad>/aud-07/check_anchors.py formal/specification/audit/aud-07/anchors.yaml
anchors=238 cited=238 files_from_HEAD_fallback=3 failures=0
exit=0
```
