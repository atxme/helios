# B60b — conception (D-42, D-55 proposé, D-37)

Base : faits relevés dans `d42-facts.md` et `d37-facts.md` (branche dédiée `728e3c9f`). Aucun format sur le fil ne change.

## D-42 — accepter la feuille PQ gateway active ou suivante

Constat : la gateway sert une seule feuille (créneau `Active`, ou `Candidate` après `activation_at` **et** un redémarrage opérateur) et compare `gateway_certificate_fingerprint` par égalité stricte. Le challenge ne dit rien de la feuille servie. Orion épingle une seule feuille PQ (`settings.gateway_pq_certificate`), jamais mise à jour après l'enrôlement, et n'utilise pas `acceptable_pq_fingerprints(now)` de son état de confiance (actif, plus suivant dès `activation_at`).

Proposition :
1. **Ensemble accepté** : la négociation lit l'état de confiance du profil (nouvelle méthode d'`IdentityProvider`, par exemple `acceptable_gateway_identities(profile, now)`, qui rend les paires TLS/PQ active et suivante autorisées à `now`). La vérification de la réponse (`aether` `verify`) accepte une feuille dont la chaîne passe sous la `CA-PQ` épinglée **et** dont l'empreinte appartient à cet ensemble (API à ensemble au lieu d'une feuille unique ; le côté gateway n'appelle pas cette fonction).
2. **Feuille visée dans la requête** : après la poignée de main QUIC, Orion lit le certificat TLS présenté par la gateway. Le créneau servi (actif ou candidat) bascule d'un bloc au redémarrage : si le certificat TLS présenté est la feuille TLS suivante (et diffère de l'active), Orion vise l'empreinte PQ suivante ; si c'est l'active, l'empreinte PQ active. Si les deux créneaux ont la même feuille TLS (rotation PQ seule), Orion vise la suivante puis, sur `rejected`, l'active à la tentative suivante (`KEY_NEGOTIATION_ATTEMPTS` = 3). Avant `activation_at`, l'ensemble ne contient que l'active : rien ne change.
3. Le §13 étape 7 et la ligne du tableau (« active ou suivante autorisée ») disent déjà cela : pas de changement de contrat, sauf peut-être une phrase sur le choix de la feuille visée (à décider en revue : constat ou silence).

Garanties : aucune feuille hors de l'état de confiance n'est acceptée ; la chaîne sous `CA-PQ` reste exigée ; un `rejected` n'apprend rien de plus qu'aujourd'hui ; coût d'une tentative refusée : une connexion, sous la limite de 8 par identité et par minute.

## D-55 (nouvel écart, à classer) — épinglage TLS de QUIC

Constat : Orion installe un seul DER (`gateway_ca_der`) comme unique racine rustls ; la feuille TLS suivante n'est jamais acceptée. Dès que la gateway redémarre sur son créneau candidat avec une nouvelle feuille TLS, la poignée de main QUIC échoue avec une erreur terminale : **une rotation d'identité gateway coupe tous les clients** jusqu'à réenrôlement. Ce n'est pas dans `AUD-08`.

Proposition : fiche `D-55`, disposition `code` (le contrat dit « état actif/suivant » et ROTATION-CERTIFICATS interdit de retirer l'ancienne épingle avant la fin du chevauchement ; le code ne connaît qu'une épingle). Correction : les racines acceptées pour QUIC sont les feuilles TLS active et suivante autorisées à `now`, lues au même état de confiance que D-42. À traiter avec D-42 (même lecture d'état).

## D-37 — renégocier à l'activation d'une identité cliente renouvelée

Constat : la gateway accepte la nouvelle identité dès `activation_at` et retire l'ancienne à `not_after` (balayage de 60 s). Aucun créneau gateway n'est lié à l'identité cliente : garder l'ancien PSK ne casse rien jusqu'à `not_after`. Toute renégociation d'Orion promeut d'abord l'identité (`prepare_for_profile`) et présente donc déjà la nouvelle. La tâche de renouvellement de certificat est par connexion et avortée sur Down/Failed ; `VpnController::poll_renewal` tourne à chaque tick et survit à Failed→Up.

Proposition :
1. Nouveau déclencheur `RenewalTrigger::IdentityActivation`. À la pose d'un reçu, Orion note dans le reçu l'`activation_at` d'une identité cliente suivante si elle existe (nouvelle méthode d'`IdentityProvider`, pas de lecture du magasin protégé à chaque tick). `poll_renewal` déclenche le renouvellement quand `now >= activation_at`, une seule fois par reçu, par le même chemin que les autres déclencheurs (`start_renewal`, `renewal_path` : QUIC dans le tunnel ou port public sur lien étroit).
2. Déconnecté à `activation_at` : rien à faire, la connexion suivante promeut et présente la nouvelle identité.
3. Contrat §12.3 : la ligne « rotation de l'identité cliente » devient « activation (`activation_at`) d'une identité cliente renouvelée » ; les lignes « changement de réseau détecté par le poste » et « incident déclaré par l'opérateur » sont retirées, avec une phrase disant que ces cas relèvent du vieillissement du handshake (§12.5, Orion à 150 s — la fiche cite à tort §12.4, qui est la récupération gateway à 300 s).
4. Hors fiche, à noter : la libération à la déconnexion signe sans promouvoir ; après `not_after` de l'ancienne identité, elle sera refusée (filet : récupération gateway).

## Escalade

Pas de changement de format ni de compatibilité. D-42 et D-37 appliquent des décisions du responsable. D-42/D-55 touchent la section « Identity, trust and crypto » de l'`AGENTS.md` racine (épinglage) : soumis au responsable avant implémentation.

## Décisions du responsable (2026-12-14)

- D-42 : visée par lecture du certificat TLS servi après la poignée de main QUIC (option recommandée), repli suivante puis active si les deux créneaux partagent la feuille TLS. Pas de changement de protocole.
- D-55 : fiche ouverte, classée `code`, traitée dans B60b avec D-42.
