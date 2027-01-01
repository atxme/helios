# Note technique — négociation de clé pré-WireGuard v5

**Statut** : **partiellement implémenté**. Le protocole servi par le code est
la v5 ; la [v4](NEGOCIATION-DE-CLE-V4.md) n'est plus servie. Cette note reste
un **contrat à finir d'implémenter**, pas une description du système.

> Une revue du 6 août 2026 a établi que la mention « implémenté à trois
> exceptions » portée ici auparavant était fausse : sept défauts bloquants et
> plusieurs écarts subsistaient. Six des sept ont été corrigés.
>
> Deux revues du 7 août 2026 ont montré que la correction du cinquième — la
> machine d'état générationnelle — était incomplète, et que deux défauts
> bloquants restaient dans le cycle transactionnel du PSK. Ils sont corrigés à
> leur tour :
>
> - la **génération n'était pas réservée** avant la pose du candidat. `prepare`
>   la lisait sans l'incrémenter et le slot continuait de décrire le PSK
>   *déplacé*, si bien qu'un `release` visant l'ancienne transaction ou une
>   récupération décidée sur un instantané vieux de dix secondes correspondait
>   encore, vidait le plan de données sous le candidat, et laissait la gateway
>   signer un commit pour un PSK qu'elle ne détenait plus. L'état `preparing`
>   du [§11.1](#111-états-gateway) existe désormais, la génération est prise
>   sous le **même** verrou que la réservation du pair, et la confirmation
>   revérifie l'appartenance du slot avant de persister le plancher et de
>   signer ;
> - l'**échéance absolue annulait sans rollback**. Les 90 s du
>   [§4.5](#45-délais-et-limites) étaient un `timeout` autour de toute la
>   connexion : à l'échéance la tâche était détruite, et détruire une future
>   n'exécute aucun chemin de sortie. Le candidat restait posé, le pair réservé
>   et la transaction active — un pair admis pouvait s'enfermer dehors avec une
>   seule connexion inachevée. Chaque phase est maintenant bornée par ce qui
>   reste de l'échéance, et une garde de destruction rattrape le cas résiduel.
>   La garde ne se désarme qu'**après** le retour du rollback : le désarmer
>   d'abord rouvrait exactement le trou qu'elle bouche, puisque le rollback est
>   lui-même un `await` que l'échéance peut détruire. Le repos du §11.3 se lit
>   donc sur le slot, pas sur la présence d'un enregistrement de transaction —
>   une préparation interrompue peut ne jamais avoir inséré cet enregistrement,
>   alors que le slot sait déjà qu'une écriture backend a été tentée.
>
> Une revue supplémentaire du 7 août a fermé les deux dernières courses de cette
> correction. Un `release` pouvait annuler `preparing` pendant la dérivation,
> puis la tâche initiale reprenait, posait quand même son candidat et recréait
> une transaction sans propriétaire. Et un `release` pouvait observer le
> candidat, perdre la course contre `confirm`, puis répondre `released` sans
> retirer le PSK désormais committé. La vérification d'appartenance, l'écriture
> backend et l'insertion de la transaction forment maintenant une seule
> section sérialisée ; la classification et l'application du `release` aussi.
> Si le commit gagne, le `release` retire le PSK committé.
>
> La seconde de ces deux courses a été **fermée autrement** par la revue du
> 8 août : un `release` arrivé pendant `preparing` ne restaure plus rien, c'est
> un no-op. La garde de rollback de la connexion qui prépare est la seule
> sortie du candidat, et elle survit à la destruction de sa tâche — d'où la
> priorité 2 du [§11.1](#111-états-gateway) telle qu'elle est écrite
> aujourd'hui.
>
> Sont posés au passage : la période de repos de dix secondes après rollback
> une fois l'installation du candidat tentée
> ([§4.5](#45-délais-et-limites), [§11.3](#113-causes-de-rollback)) ;
> les paramètres de transport normatifs — idle timeout de 50 s, fenêtres de
> `196620` octets, reprise TLS et 0-RTT explicitement désactivés des deux
> côtés, limites de flux annoncées des deux côtés ; la **priorité 2 du
> [§11.1](#111-états-gateway)**, dont la rédaction du 7 août faisait annuler la
> transaction par un `release` visant le candidat — **remplacée le 8 août** par
> le no-op, seule la garde de rollback défaisant un candidat ; et la
> **résolution de l'identité avant le challenge** du [§5.3](#53-erreurs-publiques),
> une empreinte TLS non admise étant refusée sans qu'un challenge lui soit
> émis, le budget par identité n'étant débité que d'un pair admis, et la clé
> WireGuard de la requête étant vérifiée contre le pair résolu au lieu de
> servir elle-même de clé de recherche.
>
> **Limites d'implémentation restantes** :
>
> - la **validation du fournisseur d'aléa** du §4.3. Le reste de l'alignement
>   cryptographique du 16 août est livré : toute signature ML-DSA-87 passe par
>   `aether::ml_dsa`, qui exige le `ctx` non vide du §8, refuse un contexte
>   vide, celui d'un autre type, un NUL ou un octet non imprimable, et refuse
>   un message qui ne s'ouvre pas sur son domaine — le préfixe interne et le
>   contexte externe sont deux contrôles distincts, tous deux appliqués. Une
>   signature HashML-DSA ne vérifie pas sous ce chemin, et aucun appel n'emprunte
>   une variante préhachée. Tout tirage passe de même par `aether::random`,
>   qui ne contient **aucun** état DRBG : c'est une adaptation de type vers le
>   fournisseur, un refus ferme quand il échoue, et la bannière de démarrage que
>   ce paragraphe exige. La source est `aws_lc_rs::rand::SystemRandom` — le
>   `RAND_bytes` d'AWS-LC déjà employé pour AES-GCM, HKDF et HMAC : CTR-DRBG-AES-256
>   sans DF, avec un seed de pleine entropie, état par thread, reseed toutes
>   les 4096 générations, et
>   réinstanciation avant toute sortie après fork ou reprise d'instantané, ce
>   qui est précisément pourquoi le module n'a pas de détection de fork à lui.
>   La validation CAVP/ACVP est hors périmètre et rien ne la revendique.
>   L'adaptation native appelle `RAND_bytes_with_user_prediction_resistance`
>   via `aws-lc-sys` avec 32 octets du DRBG public séparé. Ce matériau est
>   injecté comme donnée additionnelle ; l'appel ne force pas un reseed avec
>   entropie fraîche. §4.3 ne l'exige plus avant chaque clé privée depuis le
>   25 décembre 2026, et la bannière ne revendique pas de **résistance à la
>   prédiction par appel** ;
>
>   **Migration** : le `ctx` entre dans la vérification, donc tout certificat PQ
>   émis avant ce changement cesse de vérifier. Un parc existant se ré-émet
>   (enrôlement v5 du [§15](#15-enrôlement), `heliosd init-key-negotiation --rotate`) ;
> - la **mesure sur cible du renouvellement de PSK en place**
>   ([§7.6](#76-renouvellement-dans-le-tunnel),
>   [§12.3](#123-politique-de-renouvellement)). Le renouvellement est spécifié le
>   2026-10-09 : l'essai bloquant du [§20.0](#200-essais-bloquants) est levé par
>   décision, et la recette V1 (20 renouvellements consécutifs sous trafic, noyau
>   Linux et WireGuard-NT, chemin sain puis dégradé) reste à exécuter sur cible
>   avec le code de production. Aucune de ses mesures n'existe aujourd'hui ; si
>   V1 échoue, le repli de [§12.3](#123-politique-de-renouvellement) s'applique.
>
> **Amendement du 2026-10-27 — l'enrôlement opérateur passe par Orion (F14, lots 1
> et 2).** Sur la branche `feat/f14-orion-seul-client`, non fusionnée, les gestes
> `invite`, `accept` (avec l'admission du pair par l'API d'administration dans le
> tunnel, `admin: false`, plancher ML-KEM), la signature du document, la reprise et
> la révocation se font dans Orion, onglet *Astra* ; voir
> [OPERATOR-TOOLING §6](../security/OPERATOR-TOOLING.md#6-profil-client). Les
> mentions de `astra-signer enroll` et de `helios enroll document` ci-dessous
> décrivent l'ancienne CLI, retirée au lot 7 de F14 (15 novembre 2026). Le parcours Orion est à valider
> en recette sous Windows.
>
> **Amendement du 2026-10-23 — enrôlement sans clé privée.** Le
> [§15](#15-enrôlement) est implémenté sur la branche `feat/v5-enrolement`, non
> fusionnée. L'invitation, l'acceptation et la signature du document sont des
> gestes de l'ancien `astra-signer enroll` (`invite`, `accept`, `sign-document`, `list`,
> `revoke`) sous un credential opérateur matériel ; l'ancien `helios enroll document`
> n'assemblait que le brouillon public ; Orion importe l'invitation, fait
> recopier l'empreinte `CA-PQ`, génère et scelle ses trois paires avant
> d'écrire la demande, puis complète le document signé. L'ancien
> `helios enroll`, qui livrait les clés privées dans le profil, est retiré, et
> Orion refuse un document v1 Helios en nommant la procédure qui le remplace.
> Choix d'implémentation que ce texte ne fixait pas :
>
> - une invitation exige un domaine de confiance (création du domaine dans Orion, « Astra › Coffre et clés », puis
>   `heliosd init-trust-domain`) : elle est signée sous `CA-PQ` et nomme une
>   leaf gateway émise sous elle ;
> - le registre des invitations est `~/.helios/enrollment-invitations`, que
>   `HELIOS_ENROLLMENT_REGISTRY` déplace ; chaque invitation y a son verrou ;
> - une tolérance d'horloge de 300 s s'applique au bord d'ouverture de la
>   fenêtre seulement, jamais à l'échéance ;
> - l'admission passe par la ligne `heliosd peer add` qu'imprime
>   « Accepter une demande… » dans Orion (« Astra › Enrôlement »), à partir de la demande ;
> - `client_pq_certificate` est le base64 du JSON de la leaf, l'encodage de
>   `gateway_pq_certificate` ; le document refuse flottants et entiers
>   au-delà de 2^53, que JCS ne signe pas sans ambiguïté ;
> - l'identité scellée s'appelle `enrollment-<request_id>` : le document ne
>   nomme aucune identité, et le profil n'en porte pas ;
> - un document qu'aucune demande en attente n'attend s'affiche en brouillon
>   sans clé privée, non vérifié — rien sur le poste ne permettrait de le
>   vérifier — et n'est jamais complété par une clé locale ;
> - le point 4 du [§15.3](#153-authentification-du-document) est appliqué
>   strictement : la clé WireGuard gateway, le `server_name`, la leaf gateway
>   et la `CA-PQ` du bloc de confiance doivent être ceux de l'invitation
>   confirmée. Une transition de rotation survenue entre l'invitation et le
>   document n'est pas acceptée : elle exige une nouvelle invitation.
>
> Non validé ici : le scellement DPAPI réel, une YubiKey réelle et le parcours
> Windows complet, qui ne s'exécutent pas sous WSL2.
>
> **Amendement du 2026-10-19 — état `revoked`.** La priorité 1 du
> [§11.1](#111-états-gateway) est portée par le sérialiseur du slot. Le retrait
> d'un pair — `peer remove`, API ou fichier — arrive à la gateway comme un
> nouveau `network.toml` : l'orchestrateur retire le pair du plan de données et
> refuse dès lors toute pose de PSK pour lui. Le slot l'apprend sous le verrou
> que tiennent toutes ses transitions : chaque section qui agit sur un slot —
> préparation, pose du candidat, confirmation, commit, rollback, `release`,
> récupération — confronte d'abord ce slot à l'admission courante, et le
> balayage de récupération, toutes les 10 s, fait de même pour les slots que
> rien ne touche. Ces deux contrôles réalisent la révocation que la publication
> de la configuration qui retire le pair enregistre
> ([§11.1](#111-états-gateway), priorité 1). Un pair qui n'est plus admis passe
> en `revoked` : génération
> incrémentée, transactions et réservation abandonnées, candidat et données de
> rollback détruits, PSK statique de référence oublié. Aucun rollback, aucune
> confirmation et aucun `release` décidés auparavant ne peuvent plus écrire :
> ils présentent une génération qu'ils ne détiennent plus. L'état est terminal
> jusqu'à une nouvelle admission de la clé, qui repart d'un slot vide sous une
> nouvelle génération. Un pair laissé bloqué par un rollback en échec redevient
> ainsi récupérable par un simple `peer remove` suivi d'une réadmission.
>
> **Amendement du 2026-10-18 — retrait de la valeur `classic`.**
> `ProtectionMode` ne porte plus que `static_psk` et `ml_kem`
> ([§19](#19-fin-des-chemins-hérités)) : un message v5 qui nomme `classic`
> échoue au décodage. `classic` désignait en réalité l'absence de négociation,
> et c'est désormais ce qu'il exprime : un pair WireGuard ordinaire n'a aucun
> plancher (`minimum_key_negotiation_mode` absent de `network.toml`) et ne
> négocie pas. Un pair qui négocie doit avoir un plancher, et un plancher
> suppose une identité PQ ; le chargement refuse les deux incohérences. Un
> `network.toml` antérieur qui porte encore `"classic"` est refusé au
> chargement, et `heliosd run` le réécrit avant son premier chargement : un
> pair sans identité PQ perd la clé, un pair avec identité PQ reçoit `ml_kem`.
> La réécriture conserve les valeurs du fichier, pas ses commentaires ni
> l'ordre de ses clés. Un manifeste de coffre Orion antérieur dont l'octet
> `mode_id` vaut `0` se lit comme `ml_kem` et s'écrit à `2` au scellement
> suivant. Le profil Orion `type = "classic"` — WireGuard générique — est
> inchangé : le discriminant de type de profil, livré auparavant, est porté par
> le document `.orion`, scellé par le manifeste v5 et lu par le chemin de
> connexion.
>
> **Amendement du 2026-10-09 — renouvellement dans le tunnel.** Le
> renouvellement automatique du PSK `ml_kem`, déclenché par Orion à 80 % de la
> durée de vie ou du plafond d'octets et négocié dans le tunnel, est spécifié au
> [§7.6](#76-renouvellement-dans-le-tunnel) et au
> [§12.3](#123-politique-de-renouvellement). Sa conception est dans
> [renouvellement-psk-design](../superpowers/specs/2026-10-09-renouvellement-psk-design.md). Sa validation sur cible n'est pas faite.
>
> **Ce qui est en place et couvert par la régression** : challenge à usage
> unique, liaison à la gateway visée, ML-DSA-87, engagement HMAC du PSK
> statique, trois codes d'erreur, point de non-retour, preuve de handshake
> WireGuard au commit, machine d'état
> générationnelle par pair avec état `preparing`, réservation de la génération
> sous le verrou de la réservation du pair et compare-and-swap avant chaque
> écriture backend, installation et enregistrement du candidat atomiques
> vis-à-vis d'un `release`, classification et application du `release` dans la
> même transition, rollback garanti même quand la tâche est détruite, période
> de repos après rollback dès que l'installation est tentée, PSK statique hors
> du cycle
> transactionnel, `psk_lifetime_secs` signé et contrôlé, récupération par
> vieillissement, keep-alive posé par la gateway, plancher `ml_kem` à
> l'admission, résolution de l'empreinte TLS vers son unique pair admis avant
> toute émission de challenge, et les bornes DoS du
> [§4.5](#45-délais-et-limites) — challenge unique par connexion, durée absolue
> de 90 s bornant chaque phase, budget par préfixe IPv6 `/64`, budget par
> identité admise, reprise TLS et 0-RTT désactivés, flux et fenêtres bornés des
> deux côtés.
>
> Le **cycle complet des certificats est implémenté** : leaf PQ gateway
> émise par `CA-PQ`, slots actif/suivant, générations anti-rollback, import
> manuel de transition, Astra, renouvellement automatique, récupération
> expirée et campagnes YubiKey. Le [§21](#21-limites-connues) et la
> [spécification de rotation](ROTATION-CERTIFICATS.md) détaillent les
> décisions opérateur et validations sur machines cibles restantes.

**Version** : 5

**Date de la note** : 2026-08-09

Cette note décrit le protocole **cible**, révisé après la revue de sécurité de
la v4. Elle complète [ADR-005](../adr/ADR-005-NEGOCIATION-DE-CLE.md), dont
l'amendement du 6 août 2026 porte les décisions qui renversent des choix
antérieurs. Le cycle de vie des certificats, Astra, ses formats de transition,
le renouvellement automatique et la récupération expirée sont normés dans la
note [rotation des certificats v5](ROTATION-CERTIFICATS.md) et
[ADR-008](../adr/ADR-008-ASTRA-AUTORITE-CERTIFICATS.md).

Le code sert déjà une partie de cette cible en v5. Cette note reste un contrat
à finir d'implémenter : le bloc d'état en tête distingue les mécanismes en
place de ceux qui manquent. La v4 n'est conservée que comme historique.

Les noms de structures et de fonctions cités sont ceux qu'attend le code Rust
après bascule.

## 0. Ce que la v5 change, et pourquoi

La revue de la v4 a identifié vingt défauts ou zones grises. Le tableau
suivant est l'index de leur traitement ; chaque ligne renvoie à la section
normative.

| # | Défaut v4 | Traitement v5 | § |
| --- | --- | --- | --- |
| 1 | La session QUIC survit au commit et sert de lien de vivacité | QUIC est **fermé** après le commit ; la vivacité revient à WireGuard | [§12](#12-fin-de-session-et-vivacité) |
| 2 | Cycle de vie du PSK défini par un timeout QUIC | Cycle de vie explicite : `release` signé dans WireGuard, remplacement atomique, révocation, vieillissement du handshake, durée maximale | [§12.2](#122-cycle-de-vie-du-psk) |
| 3 | Anti-rejeu fondé sur un cache volatil de 4096 identifiants | Phase `challenge` gateway, challenge de 32 octets à usage unique, consommé atomiquement | [§6.1](#61-challenge-gateway) |
| 4 | Horodatage présenté comme défense anti-rejeu principale | Horodatage rétrogradé en contrôle secondaire ; le cache devient de la défense en profondeur | [§6.1](#61-challenge-gateway), [§17.2](#172-rôle-résiduel-de-lhorodatage) |
| 5 | Aucune contrainte de taille ni de forme sur le PSK statique | 32 octets exactement, exigés après décodage, refus sinon | [§9.1](#91-mode-psk-statique) |
| 6 | Origine de l'aléa du PSK statique non spécifiée | Pipeline TRNG → seed/reseed → DRBG → PSK, échec ferme sans repli | [§9.1](#91-mode-psk-statique) |
| 7 | `SHA-256(static_psk)` est un identifiant stable et corrélable | Remplacé par un engagement HMAC lié à la transaction | [§9.1](#91-mode-psk-statique) |
| 8 | La requête ne nomme pas la gateway visée | `gateway_wg_public_key`, `server_name` et empreinte du certificat PQ gateway attendus, signés et vérifiés | [§7.1](#71-requête-client) |
| 9 | Liaisons cryptographiques incomplètes | Challenge, gateway et identités dans toutes les signatures et dans le HKDF | [§8](#8-authentification-des-messages), [§10](#10-dérivation-du-psk) |
| 10 | `confirmation_timeout_secs` accepté tel quel par le client | Borné localement à `[1, 45]` secondes | [§7.2](#72-réponse-gateway) |
| 11 | Codes d'erreur publics distinguant pair inconnu, plancher, downgrade | Trois codes seulement ; les motifs restent au journal protégé | [§5.3](#53-erreurs-publiques) |
| 12 | Confusion entre le `classic` d'Orion et un mode de négociation | `classic` reste un profil WireGuard générique hors protocole ; la v5 ne l'accepte jamais comme mode filaire | [§9](#9-algorithmes-de-clé), [§19](#19-fin-des-chemins-hérités) |
| 13 | Empreinte PQ `serde_json` acceptée sans borne | Absente de la v5 et refusée dès la bascule | [§19](#19-fin-des-chemins-hérités) |
| 14 | L'invitation transporte les clés privées du client | Orion génère ses clés localement ; l'enrôlement ne transporte que du public | [§15](#15-enrôlement) |
| 15 | Le document d'enrôlement n'est pas authentifié | Signature opérateur, vérification à l'import, empreinte hors bande | [§15.3](#153-authentification-du-document) |
| 16 | Effacement mémoire implicite | Zéroïsation explicite et nommée de chaque secret | [§16](#16-hygiène-mémoire) |
| 17 | Rollback et commit durable coexistent | Sémantique unique : le commit signé est le **point de non-retour** | [§11](#11-états-rollback-et-point-de-non-retour) |
| 18 | Le PSK négocié ne vieillit jamais | Politique de renouvellement : 24 h, plus événements | [§12.3](#123-politique-de-renouvellement) |
| 19 | ML-DSA-65 (catégorie 3) sous un KEM de catégorie 5 | **ML-DSA-87** : tout le protocole passe en catégorie 5 | [§4.4](#44-niveau-post-quantique) |
| 20 | Chemin de production non testé | Plan de validation explicite, cible par cible | [§20](#20-plan-de-validation) |

Trois de ces changements renversent une décision de l'ADR-005 : la fermeture de
QUIC (§5 de l'ADR), le niveau de signature (§2) et l'abandon du cache anti-rejeu
comme mécanisme principal (§3). L'amendement de l'ADR porte le raisonnement.

### Seconde revue

Une relecture du présent document a produit six constats supplémentaires. Deux
portaient sur des défauts réels de la spécification elle-même, dont un aurait
rendu le renouvellement de PSK inopérant à tous les coups.

| # | Constat | Verdict | Traitement | § |
| --- | --- | --- | --- | --- |
| A | Le renouvellement n'obtient jamais son handshake de preuve : une session WireGuard vivante ne rekeye pas parce qu'on change son PSK | **fondé** | Réinitialisation forcée côté client, observation sur les deux backends, micro-coupure nommée et bornée | [§12.3](#123-politique-de-renouvellement) |
| B | Le commit sans accusé laisse les deux bouts en désaccord | **fondé sur le fait, pas sur le remède** | Divergence énumérée, convergence démontrée ; l'accusé proposé est refusé — il déplace l'ambiguïté sans la supprimer | [§11.5](#115-perte-du-commit--divergence-tolérée) |
| C | L'échéance de 24 h n'est pas persistée, un redémarrage prolongerait les slots | **prémisse fausse, gap réel** | Un redémarrage **vide** les slots ; le vrai défaut était la mort silencieuse des tunnels, sans canal pour la dire | [§12.5](#125-redémarrage-de-la-gateway) |
| D | Le ré-enrôlement complet manque aux limites | **fondé** | Section de limites connues consolidée | [§21](#21-limites-connues) |
| E | La gateway ne contrôle pas la réutilisation du `client_nonce` | **non fondé** | La fraîcheur vient de deux valeurs produites par la gateway ; l'argument est désormais écrit plutôt que sous-entendu | [§7.1](#71-requête-client) |
| F | L'accusé `released` n'est pas signé | **fondé dans le transport alors retenu, puis rendu sans objet** | La revue du 8 août supprime l'accusé applicatif et la seconde connexion QUIC ; le retrait devient une commande best-effort dans WireGuard | [§7.5](#75-libération-signée-dans-le-tunnel) |

Le constat C mérite d'être lu en entier : la remarque était fausse sur le
mécanisme mais désignait le bon endroit. En supprimant le lien QUIC, la v5 avait
supprimé sans le remplacer le seul canal qui disait à un client que la gateway
avait perdu son PSK. Le protocole reconstruit donc cette vivacité **sur le plan
de données** — âge du dernier handshake WireGuard, lu des deux côtés — ce qui la
rend cohérente avec la décision de fond de la v5 : la vivacité se lit là où
passe le trafic.

### Revue du canal de libération

Une revue du 8 août 2026 a distingué deux opérations jusque-là confondues.
La négociation initiale doit traverser Internet **avant** WireGuard et justifie
donc le port QUIC public. La déconnexion explicite arrive, elle, après un
handshake WireGuard réussi : rouvrir ce même port public pour annoncer l'arrêt
réauthentifiait par mTLS, challenge et ML-DSA une machine qui disposait déjà
d'un canal chiffré et authentifié vers la gateway.

Le `release` reste utile pour zéroïser immédiatement un secret lors d'un arrêt
propre, mais il quitte l'ALPN public. Orion l'envoie sur l'API interne à travers
le tunnel encore monté. La gateway résout d'abord la VIP source vers son unique
pair admis, compare la clé du message à ce pair, puis vérifie la signature PQ
et l'identifiant propriétaire. Il n'existe plus de message QUIC `Release`, de
réponse `Released`, ni de challenge de libération. Une déconnexion brutale ou
un tunnel déjà mort retombe sans reprise sur la récupération à 300 secondes.

### Revue amont avant implémentation

Une troisième revue, menée avant toute écriture du module v5, a fermé huit
ambiguïtés qui auraient produit des implémentations incompatibles ou des
transitions de sécurité non atomiques.

| # | Constat | Traitement normatif | § |
| --- | --- | --- | --- |
| G | La confirmation était une affirmation du client, sans preuve WireGuard côté gateway | Le commit exige aussi une progression du handshake observée par la gateway après la pose | [§11.2](#112-ordre-des-opérations-au-commit), [§13](#13-déroulement-nominal) |
| H | `release`, rollback, échéance, récupération et révocation pouvaient courir sur le même slot | Machine d'état générationnelle et verrou unique par pair ; la révocation domine | [§11.1](#111-états-gateway) |
| I | L'enrôlement prouvait des clés mais pas l'autorisation, la fraîcheur ni la possession WireGuard | Invitation opérateur signée, à usage unique, challenge X25519 dédié et réponse liée à la demande | [§15](#15-enrôlement) |
| J | Les octets signés de l'enrôlement restaient indéfinis | Formats binaires de l'invitation et de la demande ; JCS pour le document public | [§15.3](#153-authentification-du-document) |
| K | Les 128 permis QUIC pouvaient être retenus par rafraîchissement du challenge | Une requête par phase, durée absolue, limites de flux, 0-RTT et reprise TLS désactivés | [§4.1](#41-format-et-transport), [§6.1](#61-challenge-gateway) |
| L | La validation ML-KEM ne nommait que la longueur | Contrôles d'entrée FIPS 203 et représentations canoniques obligatoires | [§4.2](#42-cryptographie), [§8](#8-authentification-des-messages) |
| M | « 24 h maximum » plus une heure de grâce valait 25 h | Retrait ferme à 24 h, la fenêtre de renouvellement est incluse | [§12.3](#123-politique-de-renouvellement) |
| N | `classic` restait dans un protocole neuf derrière une date et une horloge | `classic` est sorti du protocole v5, mais conservé comme chemin Orion vers un hôte WireGuard générique | [§9](#9-algorithmes-de-clé), [§19](#19-fin-des-chemins-hérités) |

## 1. Résumé

WireGuard doit connaître le PSK avant son premier handshake. Le protocole ouvre
donc un second port UDP public.

| Port | Fonction |
| --- | --- |
| `key_negotiation_port` | négociation de clé, par défaut `51821` |
| `wg_listen_port` | trafic WireGuard, par défaut `51820` |

Le port de négociation ne transporte aucun trafic utilisateur. Il prépare le
slot `PresharedKey` du pair WireGuard, puis se tait.

Orion choisit un mode. Helios applique exactement ce mode.

| Mode | Slot WireGuard préparé |
| --- | --- |
| `static_psk` | PSK statique déjà configuré |
| `ml_kem` | PSK frais dérivé de ML-KEM-1024 |

Ces deux modes sont les modes du **protocole Helios v5**, pas tous les modes de
connexion d'Orion. Orion conserve `classic` pour joindre directement un hôte
WireGuard générique qui ne sert pas Helios. Ce chemin ne contacte jamais
`key_negotiation_port`, ne construit aucun message v5 et n'affiche aucune
propriété de protection post-quantique du premier handshake.

Le modèle de profil rend cette frontière explicite :

```text
OrionTunnelSecurity =
    ClassicWireGuard { type = "classic" }
  | HeliosKeyNegotiation {
        type = "helios_key_negotiation",
        mode = StaticPsk | MlKem,
        key_negotiation = ...
    }
```

Un profil `classic` peut porter la configuration WireGuard ordinaire, y compris
un PSK WireGuard provisionné hors bande. Ce PSK n'en fait pas une transaction
`static_psk` v5. Réciproquement, l'absence accidentelle du bloc
`key_negotiation` ne suffit jamais à transformer un profil Helios en profil
`classic` ; le discriminant `type` est obligatoire après import. Les variantes
sont exclusives : un profil `classic` qui porte un port, un certificat, une
empreinte, un plancher ou un autre champ de négociation Helios est ambigu et
refusé, jamais « nettoyé » automatiquement.

Le protocole suit cette règle d'ordre :

1. authentifier le transport ;
2. obtenir un challenge gateway lié à la connexion ;
3. consommer le challenge à la lecture de la première requête, puis
   authentifier l'identité applicative ;
4. préparer le slot gateway ;
5. répondre au client ;
6. poser le même slot côté Orion ;
7. prouver des **deux côtés** qu'un handshake WireGuard a réussi après la pose ;
8. confirmer, committer — **point de non-retour** ;
9. **fermer la connexion QUIC**.

La différence de forme la plus visible avec la v4 est la dernière ligne. La
connexion QUIC n'est plus un lien de vivacité : elle porte une transaction, puis
disparaît. Ce qui maintient le tunnel est WireGuard et son keep-alive ; ce qui
retire un PSK `ml_kem` est un message `release` signé transporté **dans le
tunnel**, un remplacement, une révocation, une échéance, ou le constat que le
pair ne handshake plus. Le PSK statique reste gouverné par la configuration.

Le déplacement de fond est là : la vivacité se lit **sur le plan de données**,
là où passe le trafic, et non sur un canal de contrôle parallèle dont la chute
ne prouve rien sur l'état du tunnel.

## 2. Objectifs et périmètre

### 2.1 Objectifs

Le protocole fournit :

- une protection du premier handshake contre « récolter maintenant, déchiffrer
  plus tard » ;
- une authentification TLS du canal ;
- une authentification applicative ML-DSA-87 ;
- une liaison entre identité WireGuard cliente, **identité de la gateway
  visée**, transaction, challenge et PSK ;
- une **élimination** du rejeu authentifié, et non plus une réduction ;
- un plancher anti-downgrade monotone ;
- un rollback du slot gateway strictement **avant** le commit ;
- un cycle de vie du PSK explicite et borné dans le temps.

### 2.2 Hors périmètre

Le protocole ne fournit pas :

- la connexion `classic` d'Orion à un hôte WireGuard générique : elle reste une
  fonction du client, entièrement hors de ce protocole ;
- une reconnexion illimitée après échec — la renégociation automatique existe,
  mais reste bornée à trois tentatives
  ([§12.5](#125-redémarrage-de-la-gateway)) ;
- une détection **immédiate** de la disparition d'un client : elle passe
  désormais par le vieillissement du handshake WireGuard, à cinq minutes au lieu
  des trente-cinq secondes du lien QUIC de la v4
  ([§12.4](#124-récupération-dun-slot-sans-client)) ;
- une résistance à la saturation du lien réseau ;
- une protection d'un poste Orion compromis sous le compte utilisateur ;
- une révocation par CRL ou OCSP ;
- le tunnelage du DNS client ;
- la preuve matérielle du plan de données en WSL2.

## 3. Acteurs et clés

### 3.1 Acteurs

| Symbole | Rôle |
| --- | --- |
| `O` | client Orion |
| `H` | démon `heliosd` |
| `WG-O` | pair WireGuard côté client |
| `WG-H` | pair WireGuard côté gateway |
| `CA-TLS` | CA opérateur des certificats X.509 clients |
| `CA-PQ` | CA opérateur ML-DSA-87 des certificats clients |
| `DP` | plan de données WireGuard |

### 3.2 Identité WireGuard

Chaque pair est identifié par sa clé publique WireGuard Curve25519.

La clé publique cliente apparaît dans le profil Orion, la table des pairs
Helios, le certificat PQ client, la requête de négociation et la dérivation du
PSK.

La clé publique gateway apparaît dans le profil Orion, le certificat PQ gateway,
le **challenge**, la **requête**, la réponse et la dérivation du PSK. En v4 elle
n'entrait pas dans la requête : c'était le défaut n° 8.

### 3.3 Identité TLS

QUIC utilise TLS 1.3 avec authentification mutuelle.

La gateway présente un certificat X.509 auto-signé. Orion le vérifie avec
`server_name` et contre les certificats TLS que son état de confiance autorise à
l'instant : celui de la paire active et, à partir de `activation_at`, celui de la
paire suivante ([spécification de rotation](ROTATION-CERTIFICATS.md)). Un état de
confiance révoqué ou illisible fait refuser la connexion. Pour tout profil qui
porte un état de confiance, Orion ne retombe jamais sur le certificat
d'enrôlement. Seule exception : un profil sans bloc de confiance, antérieur au
[§19](#19-fin-des-chemins-hérités), est vérifié contre son épingle d'enrôlement,
qui est sa seule racine ; il ne peut pas pivoter. Cette exception ne couvre
jamais un état de confiance présent mais révoqué ou illisible.

Orion présente un certificat X.509 signé par la `CA-TLS` active ou suivante
autorisée par la [spécification de rotation](ROTATION-CERTIFICATS.md). Helios
calcule son empreinte SHA-256 DER et la compare à la génération TLS/PQ admise
pour la clé WireGuard. Une empreinte TLS et une empreinte PQ clientes ne peuvent
chacune appartenir qu'à un seul pair, génération active et suivante comprises.
L'admission, le chargement initial et le hot-reload refusent les doublons en
nommant les deux clés WireGuard concernées ; c'est ce qui rend totale la
résolution mTLS vers un pair avant le challenge. La gateway évalue la confiance
du client à la requête et la relit au commit
([§11.2](#112-ordre-des-opérations-au-commit)).

Un certificat client révoqué, expiré ou retiré après renouvellement est
refusé avant le challenge et lors de la préparation. Dès que le registre
contient une fiche pour la clé WireGuard du pair, les empreintes d'admission
de `network.toml` ne peuvent plus autoriser la négociation ni le `release`
([rotation, §10.2](ROTATION-CERTIFICATS.md#102-effet)).

TLS protège le transport et réduit l'exposition du parseur. TLS n'est pas
l'ancre post-quantique du protocole.

### 3.4 Identité PQ applicative

La couche applicative utilise **ML-DSA-87** (FIPS 204, catégorie NIST 5).

Le certificat PQ est un objet JSON `PqCertificate` de version `2` :

| Champ | Rôle |
| --- | --- |
| `version` | version du certificat, `2` en v5 |
| `serial` | série aléatoire de 16 octets, non nulle |
| `subject` | nom de l'identité |
| `issuer` | nom de l'émetteur |
| `role` | `gateway` ou `client` |
| `wireguard_public_key` | clé WireGuard liée |
| `ml_dsa_87_public_key` | clé publique ML-DSA-87 en base64 |
| `not_before_unix` | début de validité |
| `not_after_unix` | fin de validité |
| `ml_dsa_87_signature` | signature de l'émetteur en base64 |

Les certificats client et gateway sont signés par `CA-PQ`. La clé privée de
cette CA reste sur le poste opérateur. La gateway génère et scelle sa propre clé
ML-DSA-87, prouve sa possession dans une demande publique, puis reçoit sa leaf
signée ; elle ne reçoit jamais la clé privée de CA. La v5 refuse une leaf
gateway auto-signée : dès que le profil a une ancre `CA-PQ`, Orion n'accepte
qu'une leaf qui vérifie sous une ancre en vigueur, à l'import du profil comme à
chaque réponse, même si la leaf auto-signée est celle que le profil épingle.
Seul un profil sans ancre, émis avant le domaine de confiance, garde sa leaf
auto-signée épinglée.

Le profil épingle la CA déjà confirmée hors bande et conserve au plus une leaf
gateway active et une suivante, conformément à la
[spécification de rotation](ROTATION-CERTIFICATS.md). Pendant un chevauchement,
l'ancre suivante n'est pas épinglée hors bande : elle est authentifiée par la
transition signée par l'ancre sortante, et deux ancres au plus sont en vigueur
à l'instant ([§9.2 de la rotation](ROTATION-CERTIFICATS.md#92-état-et-émission)).
Une leaf gateway est vérifiée sous l'une de ces ancres. L'empreinte singulière
d'une requête reste celle de la leaf exactement utilisée par cette transaction.

La vérification du certificat contrôle :

- la version, qui doit valoir `2` ;
- la série ;
- le rôle attendu ;
- pour la gateway, le sujet égal au `server_name` et la clé WireGuard égale à
  celle du profil Orion ;
- pour le client, la clé WireGuard égale à celle de la requête et l'empreinte
  égale à celle du pair admis ;
- `not_before_unix < not_after_unix`, une durée
  `not_after_unix - not_before_unix` de 825 jours au plus et la période de
  validité courante, par comparaisons vérifiées sans soustraction ;
- la longueur et la forme des clés ML-DSA-87 ;
- la signature de l'émetteur.

**Durée maximale (fiche D-65).** La borne de 825 jours s'applique à l'émission
et à chaque vérification, pour la gateway comme pour le client, même si
l'autorité a signé le certificat. Une leaf plus longue est donc refusée dès la
négociation suivante, et le poste ou la gateway qui la porte doit en recevoir
une nouvelle par réenrôlement ou par remplacement de son identité.

Pour le certificat client, la gateway fait ces contrôles à la requête, avec la
révocation et les épingles et ancres en vigueur, puis les refait au commit :
un certificat devenu expiré ou révoqué pendant la transaction ne peut pas
committer ([§11.2](#112-ordre-des-opérations-au-commit), étape 4).

L'empreinte d'un certificat PQ est le SHA-256 d'une sérialisation binaire
canonique : les octets signés définis au [§8.1](#81-certificat), puis la
signature ML-DSA-87 préfixée par sa longueur `u32`. Elle est représentée en
hexadécimal minuscule.

**Une seule représentation d'empreinte existe en v5.** L'ancienne empreinte
SHA-256 de la sérialisation `serde_json` n'est plus acceptée ; voir
[§19](#19-fin-des-chemins-hérités).

## 4. Paramètres normatifs

### 4.1 Format et transport

| Paramètre | Valeur |
| --- | --- |
| version applicative | `5` |
| ALPN QUIC | `helios-key-negotiation/5` |
| transport | QUIC avec TLS 1.3 mutuel |
| reprise TLS / données 0-RTT | désactivées |
| flux bidirectionnels initiés par le client | `1` exactement |
| flux unidirectionnels | `0` |
| encodage de trame | longueur `u32` big-endian puis JSON |
| taille maximale d'une trame | `65536` octets |
| champs inconnus | refusés par `deny_unknown_fields` |
| longueur transaction / nonce | 16 octets |
| longueur du challenge gateway | 32 octets |
| source aléatoire | DRBG SP 800-90A à 256 bits de la bibliothèque cryptographique, voir [§4.3](#43-exigences-sur-laléa) |
| taille maximale d'un datagramme QUIC | 1200 octets |
| découverte de MTU | désactivée |

La reprise TLS et le 0-RTT sont interdits. Chaque connexion refait le mTLS et
présente le certificat client courant ; aucune identité héritée d'un ticket de
session ne contourne ainsi la validité ou l'admission courante. Les paramètres
de transport annoncent un seul flux bidirectionnel initié par Orion et aucun
flux unidirectionnel. Un second flux est une erreur de protocole et ferme la
connexion.

La fenêtre de réception du flux et celle de la connexion valent chacune
`196620` octets, soit trois trames de `4 + 65536` octets — le maximum reçu par
un bout dans une négociation. Une implémentation ne conserve jamais plus d'une
trame complète non traitée par direction. La longueur est vérifiée **avant**
allocation du payload ; une longueur supérieure à 65536 ferme le flux sans
allouer la valeur annoncée.

Les représentations filaires sont canoniques : base64 RFC 4648 standard avec
padding, sans espace ni variante URL ; hexadécimal minuscule ; clés WireGuard
décodées de 32 octets et réencodées canoniquement ; `server_name` sous forme
DNS ASCII minuscule, sans point final, long de 1 à 253 octets, jamais une adresse
IP ; une identité créée avant cette règle garde son nom. Les noms humains
des certificats sont UTF-8 NFC et bornés à 255 octets. Toute représentation
différente est refusée, même si un décodeur permissif pourrait produire les
mêmes octets.

Le code fixe le MTU à 1200 octets sur le client et la gateway. Le matériel PQ
est fragmenté par QUIC. La découverte automatique est désactivée pour éviter un
résultat valable avant la montée de l'interface WireGuard mais invalide après
capture de la route.

Le passage à ML-DSA-87 augmente la taille des trames. Le pire cas reste borné :

| Message | Taille JSON approximative |
| --- | --- |
| `challenge` | < 1 Kio |
| requête `ml_kem` | ≈ 23 Kio |
| réponse `ml_kem` | ≈ 23 Kio |
| confirmation, commit | ≈ 7 Kio |

La borne de 64 Kio est conservée ; elle laisse un facteur deux et demi sur le
message le plus lourd. Elle doit être vérifiée par un test, pas déduite de ce
tableau.

Le `release` ne passe pas dans cette trame QUIC. Son corps JSON signé traverse
l'API HTTP interne et est borné séparément à 32 Kio avant désérialisation.

### 4.2 Cryptographie

| Paramètre | Valeur |
| --- | --- |
| KEM | ML-KEM-1024, FIPS 203 |
| clé publique ML-KEM | 1568 octets |
| ciphertext ML-KEM | 1568 octets |
| secret ML-KEM | 32 octets |
| signature applicative | **ML-DSA-87**, FIPS 204 |
| clé publique ML-DSA-87 | 2592 octets |
| clé privée ML-DSA-87 | 4896 octets |
| signature ML-DSA-87 | 4627 octets |
| KDF | HKDF-SHA-512 |
| sortie KDF | 32 octets |
| engagement PSK statique | HMAC-SHA-256 |
| PSK statique | 32 octets exactement |

La longueur n'est jamais le seul contrôle d'une entrée cryptographique.
`ML-KEM.Encaps` reçoit une clé d'encapsulation qui a passé les contrôles
d'entrée de FIPS 203, notamment le contrôle de modulus ; `ML-KEM.Decaps` reçoit
une clé de décapsulation et un ciphertext validés selon le même standard. Une
entrée de la bonne longueur mais non canonique est un refus `rejected`, jamais
une valeur réparée ou réduite silencieusement. Les clés et signatures ML-DSA-87
passent de même les contrôles de forme de FIPS 204 avant vérification.

### 4.3 Exigences sur l'aléa

Tout matériel aléatoire du protocole — `transaction_id`, `client_nonce`,
`gateway_nonce`, `server_challenge`, séries de certificats, PSK statiques,
clés ML-KEM et ML-DSA — suit le même pipeline :

```text
source d'entropie plateforme fail-closed
    → DRBG SP 800-90A de la bibliothèque cryptographique, force 256 bits
    → octets consommés
```

Deux mécanismes seulement sont admis : **HMAC-DRBG-SHA-512** ou
**CTR-DRBG-AES-256**. Ils fournissent une force de sécurité de 256 bits. Pour
CTR-DRBG, deux instanciations sont acceptables et une seule doit être annoncée :
avec **fonction de dérivation** (`use_df = true`, SP 800-90Ar1 §10.2.1.3.2), ou
avec une **entrée d'entropie pleine** d'exactement un `seedlen`
(§10.2.1.3.1) — le cas que la fonction de dérivation existe pour éviter, et
qu'un fournisseur alimenté par une source de pleine entropie satisfait. Le
démarrage annonce laquelle est en service ; il n'existe pas de troisième forme,
ni d'annonce par défaut. Le mécanisme vient de la
bibliothèque cryptographique du projet, pas d'un générateur écrit ici : Helios,
Orion et leurs caisses communes ne réimplémentent ni DRBG, ni dérivation de
seed, ni tests de santé. Une adaptation de type et de configuration est admise
seulement si elle ne produit aucun octet elle-même. Un faux fournisseur
déterministe est permis uniquement sous `cfg(test)`, ne peut être sélectionné
par aucun binaire livré et n'est jamais présenté comme conforme.

**La validation CAVP/ACVP du fournisseur n'est pas exigée par cette version.**
Un déploiement qui la veut construit la même bibliothèque dans sa variante
validée : le mécanisme et le format filaire sont identiques, seule la
paperasse change. Réciproquement, aucun code, journal ni document du projet ne
présente le pipeline comme validé tant que cette variante n'est pas celle qui
tourne, et un numéro de certificat ne s'affirme jamais depuis une constante
compilée.

Le démarrage journalise sans secret le fournisseur, sa version, le mécanisme
choisi, l'activation de `use_df` pour CTR-DRBG et l'intervalle de reseed
annoncé.

Le choix du mécanisme est local, explicite et journalisé ; il ne se négocie pas
sur le fil. L'absence de fournisseur utilisable est une erreur de démarrage,
sans bascule silencieuse vers un PRNG généraliste. Un processus n'émet un
identifiant, une clé, un PSK ou un challenge que si le DRBG du fournisseur est
`instantiated` et que sa dernière opération d'apport d'entropie plateforme —
instanciation initiale ou reseed — a réussi. Sinon l'appel retourne une erreur
fatale et n'écrit aucun octet de sortie.

```text
instantiate : entropy_input >= 32 octets issus de la source plateforme
              + nonce >= 16 octets issu d'un tirage distinct
reseed      : intervalle fournisseur configuré <= 2^20 appels generate,
              et après chaque fork
generate    : une entrée additionnelle de 32 octets, tirée d'un DRBG distinct
              du même fournisseur, pour tout secret que le projet tire lui-même ;
              facultative pour un transaction_id, nonce ou challenge public
```

Une « génération » est un appel au DRBG, indépendamment du nombre d'octets
demandé. La borne de `2^20` est configurée dans le fournisseur ou garantie par
son profil validé ; elle n'est pas réalisée par un second DRBG applicatif.

Un reseed avec entropie fraîche avant chaque clé privée n'est **pas** exigé
(décision du 25 décembre 2026, ECA-16). SP 800-90A n'impose pas la résistance à
la prédiction, et le fournisseur ne l'offre ni par son interface Rust, ni pour les
clés ML-KEM et TLS qu'il tire lui-même. Le DRBG d'AWS-LC se réamorce toutes les
4096 générations, bien avant la borne. Ce que la règle ne couvre pas : qui lit
l'état du DRBG en mémoire peut calculer les tirages suivants de ce thread
jusqu'au reseed, sauf ceux dont il ignore l'entrée additionnelle. Il lit alors
aussi les clés du même processus. La bannière de démarrage n'annonce pas de
résistance à la prédiction.

Dans le processus enfant d'un fork, le contexte fournisseur hérité est invalide
et aucune sortie n'est permise avant réinstanciation ou reseed réussi. Il n'est
**pas** exigé que les 32 octets d'un PSK soient lus directement de la source
plateforme : l'architecture NIST distingue source d'entropie et générateur
déterministe, et le bon modèle est celui ci-dessus.

Un identifiant, nonce ou challenge entièrement nul est refusé à la réception,
mais ce contrôle ne remplace pas le fournisseur : un générateur défaillant n'a
pas le droit de produire puis filtrer la valeur. Un échec de la source
plateforme, de son test de santé, d'instanciation, de reseed ou de génération
est une **erreur ferme**. Aucun repli vers l'heure, un UUID, un PRNG généraliste
ou un compteur, aucune sortie partielle, aucune génération « au mieux » et
aucun DRBG applicatif maison.

### 4.4 Niveau post-quantique

La v4 mélangeait les catégories : ML-KEM-1024 en catégorie 5, HKDF-SHA-512
au-dessus, mais ML-DSA-65 en catégorie 3. L'authentification était donc le
maillon le plus bas, et c'est elle qui protège la substitution de `kem_public_key`
sur une négociation en cours.

**La v5 tranche : ML-DSA-87, catégorie 5, sur toute la PKI de négociation.**

Ce choix a un coût d'exploitation qui n'est pas négociable : la CA opérateur PQ,
le certificat PQ gateway et **tous** les certificats PQ clients doivent être
réémis. Le parc est donc ré-enrôlé pendant la migration v4 → v5. Voir
[§18](#18-migration-v4--v5).

Ce changement ne concerne **que** la PKI de négociation de clé. Les signatures
d'artefacts éditeur restent régies par
[ADR-002](../adr/ADR-002-SIGNATURES-PQ.md) : Ed25519 **et** ML-DSA-65, trousseau
compilé, `REQUIRED_ALGS` inchangé. Confondre les deux domaines casserait la
vérification de toutes les releases déjà signées.

Les deux jeux de paramètres viennent d'AWS-LC
([ADR-009](../adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md)). **Remplacer**
ML-DSA-65 par ML-DSA-87 dans `aether::sig` casserait toute la chaîne de
livraison.

### 4.5 Délais et limites

| Paramètre | Valeur |
| --- | --- |
| dérive maximale de l'horloge | ±30 secondes |
| validité d'un `server_challenge` | 45 s depuis l'acceptation du flux |
| challenges vivants par connexion | 1 |
| demandes de challenge par connexion | 1 |
| handshakes par adresse | 32 par fenêtre de 60 secondes, par IPv4 ou préfixe IPv6 `/64` |
| négociations par identité admise | 8 par fenêtre de 60 secondes |
| **négociations** simultanées | 128 |
| négociations simultanées par adresse | 32, par IPv4 ou préfixe IPv6 `/64` |
| identifiants anti-rejeu conservés | 4096, défense en profondeur seulement |
| délai d'ouverture QUIC | 10 secondes |
| délai de réponse au `challenge_request` | 5 secondes |
| délai de réponse de préparation | 15 secondes |
| délai de confirmation WireGuard | 45 secondes, refusé hors borne par Orion |
| attente du commit par Orion, après l'envoi de sa confirmation | 5 secondes, traité en [§11.5](#115-perte-du-commit--divergence-tolérée) |
| délai laissé au client pour lire le commit, côté gateway | 5 secondes, informatif |
| durée absolue d'une connexion après Retry | 90 secondes, non renouvelable |
| idle timeout QUIC | 50 secondes |
| repos après un rollback survenu une fois l'installation tentée | 10 secondes par pair |
| durée de vie maximale d'un PSK `ml_kem` | 24 heures |
| plafond d'octets d'un PSK `ml_kem` | 100 Gio, constante non signée ([§12.3](#123-politique-de-renouvellement)) |
| déclenchement du renouvellement | à 80 % de la durée de vie ou du plafond, le premier atteint (90 % de la durée avant le 2026-10-09) |
| retrait ferme par échéance | à 24 heures ou 100 Gio, sans grâce supplémentaire |
| keep-alive QUIC | **aucun** |
| expiration du lien QUIC | **sans objet** |
| keep-alive persistant WireGuard, des deux côtés | 25 secondes, posé par la gateway |
| période d'observation du plan de données | 10 secondes |
| âge de handshake déclenchant la renégociation Orion | 150 secondes |
| âge de handshake déclenchant la récupération gateway | 300 secondes |

La limite par adresse est plus large que la limite par identité, car les postes
d'un même site partagent souvent une adresse. À 32, dix postes qui reviennent
ensemble après une coupure ont chacun leurs trois essais. Elle valait 8 avant le
24 décembre 2026. La valeur 32 reste à confirmer par un essai de charge.

Cette limite ne dit pas combien de connexions une adresse garde ouvertes. Une
connexion peut durer 90 secondes, plus que la fenêtre de 60 : une seule adresse
pourrait en accumuler jusqu'à 96. Une seconde limite borne donc les connexions
**tenues en même temps** par une adresse à 32, soit un quart des 128 places. La
place est rendue dès que la connexion se termine, quelle qu'en soit la cause. Il
faut au moins quatre adresses pour occuper toutes les places ; un attaquant qui en
détient davantage peut toujours saturer le port. Les tunnels déjà montés n'en
dépendent pas, jusqu'à leur renouvellement.

Les deux derniers seuils sont les seuls signaux de vivacité du protocole, et ils
se lisent tous deux sur le plan de données. Ils encadrent les 180 secondes au
bout desquelles WireGuard abandonne lui-même une session : Orion répare avant,
la gateway récupère après. Aucun des deux ne doit descendre sous les
120 secondes de la période de rekey, sous peine de traiter un tunnel sain comme
mort.

Le seuil client de 150 secondes est **le même nombre** que
`HANDSHAKE_STALE_AFTER_SECS`, déjà défini côté gateway et déjà partagé par
l'orchestrateur et l'API. Ce n'est pas une coïncidence à laisser implicite :
c'est l'âge au-delà duquel, dans ce dépôt, un handshake ne prouve plus rien. La
récupération gateway est la seule à s'en écarter, et
[§12.4](#124-récupération-dun-slot-sans-client) dit pourquoi.

La limite de 128 est désormais une limite de **négociations simultanées**, pas
de tunnels. Une connexion QUIC ne vit plus que le temps d'une transaction —
quelques centaines de millisecondes en régime nominal. Le nombre de tunnels
WireGuard établis n'est plus borné par ce paramètre.

Le permis global est acquis après validation de l'adresse et libéré au premier
des événements suivants : fermeture, erreur, fin de transaction ou échéance
absolue de 90 secondes. La gateway observe la fermeture pendant la préparation
et pendant l'attente du handshake ; elle défait alors le candidat, puis rend la
place. Une fois le handshake prouvé, elle termine le commit avant de la rendre.
Orion ferme s'il n'a pas reçu le commit cinq secondes après sa confirmation :
une preuve plus tardive ne trouve donc plus de candidat à valider. Un client qui
disparaît sans fermer n'est pas vu avant l'idle timeout ou l'échéance absolue.
Aucun nouveau challenge, aucune nouvelle trame et aucun progrès partiel ne
repoussent cette échéance absolue. Après authentification TLS, une
seconde limite porte sur le pair que désigne l'empreinte admise, indépendamment
des adresses qu'il utilise et du certificat présenté : pendant un
renouvellement, ses deux certificats partagent le même budget. Un rollback survenu une fois l'installation d'un
candidat tentée arme en outre dix secondes de repos pour ce pair, que la pose
ait abouti, échoué ou été annulée, l'état du plan de données pouvant alors être
inconnu : une identité de négociation volée mais privée de la clé WireGuard ne
peut pas maintenir le slot en oscillation continue.

L'ALPN est versionné avec le format filaire. Une modification incompatible des
octets signés, des messages ou de la dérivation incrémente la version
applicative, les domaines cryptographiques et l'ALPN.

Le retrait du `release` public ne déclenche exceptionnellement pas une v6 : il
n'entre ni dans la négociation, ni dans la dérivation, ni dans le verdict du
commit, et son échec a toujours eu pour sémantique normative de poursuivre la
déconnexion puis de récupérer le slot à 300 secondes. Deux versions mixtes
continuent donc d'établir exactement le même tunnel ; elles perdent seulement
l'effacement anticipé best-effort. Une gateway mise à jour refuse le message
QUIC historique comme une erreur `protocol`, sans trame de réponse
([§5.3](#53-erreurs-publiques)), et ne lui donne aucun autre sens.

## 5. Format de transport

### 5.1 Trame

Chaque message est encodé ainsi :

```text
length: u32 big-endian
payload: length octets de JSON UTF-8
```

La longueur autorisée va de 1 à 65536 octets inclus.

Les tableaux `[u8; 16]`, `[u8; 32]` et `Vec<u8>` utilisent l'encodage JSON de
Serde. Ils apparaissent donc comme des tableaux d'entiers JSON. Les clés et
signatures représentées par des chaînes sont en base64.

### 5.2 Messages serveur

Le serveur envoie une enveloppe taguée :

```json
{"type":"challenge","challenge":{}}
```

```json
{"type":"response","response":{}}
```

```json
{"type":"committed","commit":{}}
```

```json
{"type":"error","error":{"code":"rejected"}}
```

L'enveloppe publique ne contient ni `release`, ni accusé de retrait. Une fois
le commit émis, toute libération explicite passe par le tunnel WireGuard selon
le §7.5. Le type QUIC historique `release` est une erreur `protocol`, même
après authentification : il ne se décode plus et la connexion est fermée sans
trame de réponse.

### 5.3 Erreurs publiques

La v4 exposait sept codes. Trois d'entre eux — `identity_mismatch`, `downgrade`,
`busy` — répondaient à des questions qu'un attaquant n'avait pas le droit de
poser : ils permettaient d'énumérer les pairs admis et de lire l'état de leur
plancher depuis un port public.

La v5 n'expose que trois codes :

| Code | Signification | Quand |
| --- | --- | --- |
| `protocol` | trame, encodage ou version invalides | avant toute authentification |
| `rejected` | demande refusée | tout refus après authentification, hors `internal` |
| `internal` | échec après authentification | génération du pair épuisée à la réservation ; échec de la pose ou panne après elle |

L'authentification est ici la fin du mTLS avec résolution du pair admis. Après
elle, la gateway n'émet jamais `protocol` en réponse à un message décodé : une
version non servie, un message hors séquence, une représentation non canonique,
une demande mal formée et une défaillance de la gateway avant la pose
(horloge, tirage aléatoire, signature) reçoivent `rejected`. Parmi les échecs qui
précèdent la pose, seule une génération du pair épuisée répond `internal`.

Seule exception : une trame qui ne se décode pas avant la demande (longueur,
JSON ou type de message invalides), dont le `release` QUIC historique
([§4.5](#45-délais-et-limites), [§5.2](#52-messages-serveur)), est une erreur
`protocol`. Aucune trame ne lui répond : la gateway ferme la connexion et
journalise le motif.

`rejected` couvre indistinctement : pair inconnu, empreinte TLS incorrecte,
certificat PQ invalide ou non admis, signature invalide, challenge absent,
expiré ou déjà consommé, horodatage hors fenêtre, mode sous le plancher, mode
indisponible, transaction concurrente, gateway visée incorrecte. Le client ne
peut pas distinguer ces causes par le code ou la forme de la réponse. La raison
de fermeture QUIC est elle aussi la même pour tous les refus qui répondent par
une trame avant la réponse de préparation ; un pair non admis (`rejected`), le
débit par identité (`rate`) et une trame indécodable (raison vide) ferment sans
trame.
L'échéance absolue de la connexion et l'idle timeout QUIC peuvent eux aussi
fermer sans trame ([§13](#étape-4--validation-de-la-requête), étape 4).

`internal` ne peut être observé que par un pair déjà authentifié et admis. Il
ne dit donc rien à un attaquant non admis.

Le motif réel est journalisé côté gateway, en clair et nommé, dans le journal
protégé du service — jamais sur le réseau. Un opérateur qui diagnostique lit
`journalctl --namespace=helios -u heliosd` ; un attaquant qui sonde lit `rejected`.
Pour la négociation, il ne reprend aucun texte libre du pair : ni sa raison de fermeture QUIC,
qui peut arriver avant toute authentification, ni le contenu d'une trame
illisible, ni le nom de gateway qu'il demande. Il en garde le code de fermeture,
la position de l'erreur et le résultat de la comparaison.
Orion suit la même règle : la raison de fermeture reçue avant le challenge, qu'un
tiers placé sur le chemin peut forger pendant le handshake, n'est ni affichée, ni
journalisée, ni lue pour décider d'arrêter les tentatives ; le nom et la clé
qu'annonce la gateway sont comparés au profil sans être repris.

L'uniformité du code ne prétend pas rendre des chemins cryptographiques de
coûts différents strictement constants. La gateway ferme la connexion après
tout `rejected` et ne permet toutefois pas à une identité admise de choisir le
pair qu'elle sonde : dès le mTLS terminé, l'empreinte DER du certificat TLS est
résolue vers **son** unique pair admis. La clé WireGuard de la requête doit être
celle de ce pair. Une empreinte inconnue est refusée avant émission d'un
challenge. Le champ fourni par la requête n'est jamais une clé de recherche
dans la table des pairs.

## 6. Phase préalable : le challenge

### 6.1 Challenge gateway

C'est le changement de fond de la v5 en matière d'anti-rejeu.

En v4, une requête entièrement authentifiée restait rejouable pendant sa fenêtre
de trente secondes si son identifiant avait été évincé du cache de 4096 entrées
ou si le démon avait redémarré. La défense était probabiliste et dépendait d'un
état volatil.

En v5, la gateway impose sa propre fraîcheur.

```text
O → H : {"type":"challenge_request", "protocol_version": 5}
H → O : {"type":"challenge", "challenge": {
            "protocol_version": 5,
            "server_challenge": [32 octets],
            "gateway_wg_public_key": "…",
            "server_name": "…",
            "expires_in_secs": 45
        }}
```

Règles normatives :

1. Le challenge fait **32 octets**, produit par le pipeline de
   [§4.3](#43-exigences-sur-laléa).
2. Il est **à usage unique**.
3. Il vit **dans l'état de la connexion QUIC**, pas dans une table globale. Une
   connexion détient exactement un challenge. Un second `challenge_request`
   est une erreur de protocole et ferme la connexion ; il ne rafraîchit ni le
   challenge ni l'échéance absolue.
4. Il expire 45 secondes après que la gateway a accepté le flux, et non après
   son émission : l'échéance est posée avant la lecture du `challenge_request`.
   `expires_in_secs`, qui annonce toujours 45, est une borne haute de ce qui
   reste au client : le temps réellement restant est inférieur du délai écoulé
   entre l'acceptation et l'émission, et il est nul si ce délai atteint 45
   secondes. Le challenge disparaît avec la connexion si elle se ferme avant.
5. Il est **consommé atomiquement** à la lecture de la première requête
   applicative qui le porte, avant tout contrôle de cette requête. La
   connexion est son seul porteur : deux requêtes concurrentes portant le même
   challenge ne peuvent pas être acceptées toutes les deux. La consommation
   précède donc toute acceptation ; elle ne dépend pas du sérialiseur du pair,
   sous lequel seule la réservation de génération est faite
   ([§11.1](#111-états-gateway)).
6. Il entre dans le message signé de la requête, dans celui de la réponse, de
   la confirmation et du commit, ainsi que dans le sel HKDF. Le `release`
   circule plus tard dans WireGuard et ne consomme aucun challenge QUIC.
7. La première requête applicative portant ce challenge termine sa phase : un
   succès comme un refus le laissent consommé, et un refus ferme en outre la
   connexion, ce qui détruit le challenge.

Le challenge n'est **pas signé** par la gateway. C'est délibéré : signer
imposerait une opération ML-DSA-87 à chaque connexion entrante, avant toute
authentification du client, donc offrirait un amplificateur de déni de service
à quelques paquets près. Un challenge injecté par un attaquant actif ne lui sert
à rien — la gateway n'accepte que les challenges qu'elle a elle-même émis sur
cette connexion, et un challenge inconnu est un `rejected`.

Le fait que le challenge vive dans la connexion, et non dans une table
partagée, borne aussi sa mémoire : le plafond est déjà celui des 128 connexions
simultanées, et la durée absolue de 90 secondes empêche qu'un permis soit retenu
indéfiniment.

### 6.2 Conséquence sur le cache anti-rejeu

Le cache de 4096 identifiants de transaction est **conservé**, mais il change de
statut : il n'est plus une propriété de sécurité. Il détecte une répétition
évidente et l'écarte avant la réservation et le matériau de clé. Sa perte au
redémarrage n'ouvre aucune fenêtre.

Aucun document, aucun commentaire de code et aucun message de journal ne doit
présenter ce cache comme la défense anti-rejeu.

## 7. Objets du protocole

### 7.1 Requête client

`AuthenticatedKeyNegotiationRequest` contient :

```text
request
certificate
ml_dsa_87_signature
```

`request` contient :

| Champ | Contraintes |
| --- | --- |
| `protocol_version` | doit être `5` |
| `server_challenge` | 32 octets, identique au challenge reçu |
| `transaction_id` | 16 octets, pas tous nuls |
| `mode` | `static_psk` ou `ml_kem` ; toute autre valeur est refusée |
| `client_wg_public_key` | clé WireGuard valide |
| `gateway_wg_public_key` | clé WireGuard gateway attendue par le client |
| `server_name` | nom serveur attendu par le client |
| `gateway_certificate_fingerprint` | empreinte de la leaf PQ gateway exactement visée, active ou suivante autorisée |
| `client_nonce` | 16 octets aléatoires |
| `timestamp_unix` | non nul, dérive maximale ±30 s |
| `kem_public_key` | seulement en `ml_kem`, longueur 1568 et contrôles d'entrée FIPS 203 |
| `static_psk_commitment` | seulement en `static_psk`, HMAC-SHA-256 hex minuscule |

Les trois champs `gateway_wg_public_key`, `server_name` et
`gateway_certificate_fingerprint` sont nouveaux. Ils disent **à quelle gateway
le client croit parler**. Helios les vérifie contre sa propre identité servie
et Orion contre son état actif/suivant borné avant toute pose de slot. Une
requête authentique destinée à une gateway ne peut donc plus être rejouée contre
une autre gateway partageant la même CA opérateur — ce que la v4 n'empêchait pas
dans une infrastructure mutualisée.

La gateway ne vérifie **pas** que `client_nonce` n'a jamais été vu. C'est
délibéré et ce n'est pas une faiblesse : la fraîcheur de la dérivation ne repose
pas sur l'aléa du client. Le sel HKDF contient deux valeurs que la gateway
produit elle-même à chaque transaction — `server_challenge` et `gateway_nonce`
— et le challenge est de surcroît à usage unique. Un client qui répéterait son
nonce, par bogue ou par malveillance, n'obtiendrait donc jamais deux fois le
même PSK, et ne nuirait qu'à lui-même. Y ajouter un contrôle imposerait un
second cache volatil pour une propriété déjà garantie par construction.

Les matériaux de mode restent mutuellement exclusifs :

| Mode | `kem_public_key` | `static_psk_commitment` |
| --- | --- | --- |
| `static_psk` | absent | présent |
| `ml_kem` | présent | absent |

### 7.2 Réponse gateway

`AuthenticatedKeyNegotiationResponse` contient :

```text
response
certificate
ml_dsa_87_signature
```

`response` contient :

| Champ | Contraintes |
| --- | --- |
| `protocol_version` | doit être `5` |
| `transaction_id` | identique à la requête |
| `server_challenge` | identique à la requête |
| `selected_mode` | identique au mode demandé |
| `gateway_wg_public_key` | identique à la clé épinglée |
| `client_wg_public_key` | identique à la requête |
| `gateway_nonce` | 16 octets aléatoires |
| `kem_ciphertext` | seulement en `ml_kem`, longueur 1568 |
| `confirmation_timeout_secs` | strictement positif |
| `psk_lifetime_secs` | `86400` en `ml_kem`, `0` en `static_psk` |

Le client refuse une réponse qui sélectionne un autre mode. Le mode n'est jamais
négocié par une liste de capacités.

**Orion accepte `confirmation_timeout_secs` seulement dans `[1, 45]` secondes.**
Une valeur hors de cette plage est un refus, même signée par une gateway
légitime ; elle n'est jamais ramenée silencieusement à une borne. Orion refuse
de même toute autre valeur de `psk_lifetime_secs` pour le mode signé. En v4, une gateway compromise
pouvait immobiliser un client sur une valeur arbitrairement grande, signée et
donc acceptée sans discussion.

### 7.3 Confirmation client

```text
AuthenticatedKeyNegotiationConfirmation {
    confirmation: {
        protocol_version,
        server_challenge,
        transaction_id
    },
    ml_dsa_87_signature
}
```

La confirmation est envoyée seulement après un handshake WireGuard réussi avec
le slot nouvellement posé.

### 7.4 Commit gateway

```text
AuthenticatedKeyNegotiationCommit {
    protocol_version,
    server_challenge,
    transaction_id,
    ml_dsa_87_signature
}
```

Le client vérifie la signature du commit avant de déclarer la négociation
terminée, puis **ferme la connexion QUIC**.

### 7.5 Libération signée dans le tunnel

Le `release` porte la déconnexion explicite, que la fermeture de QUIC ne
signale plus. Il n'existe que pour un slot `ml_kem` **déjà committé**. Un PSK
statique relève de la configuration persistante : une déconnexion cesse de
l'utiliser côté client mais ne demande pas à la gateway d'effacer sa
configuration.

Le `release` n'est pas un message de l'ALPN public. Orion l'envoie avant
`VpnBackend::down()` par :

```text
POST http://<adresse-WireGuard-gateway>:8080/api/key-negotiation/release
Content-Type: application/json
```

L'adresse vient de `heliosd_url`, doit être une adresse de la gateway routée
par le tunnel déjà monté et ne déclenche aucune résolution DNS. Si elle est
absente ou hors des `AllowedIPs`, Orion ne signe ni n'envoie aucun `release`.
Orion ne cherche pas à savoir d'avance si le tunnel transporte encore du
trafic : aucun seuil de fraîcheur du handshake n'est défini, et il tente le
`release` dans le tunnel, borné à deux secondes. Dans tous les cas il
n'essaie jamais le port QUIC public en repli : si la tentative échoue ou expire,
il démonte l'adaptateur sans attendre davantage et laisse la récupération de
§12.4 agir.

Le corps, borné à 32 Kio avant désérialisation, est :

```text
AuthenticatedPskRelease {
    release: {
        protocol_version,
        installed_transaction_id,
        client_wg_public_key,
        gateway_wg_public_key
    },
    certificate,
    ml_dsa_87_signature
}
```

Le tunnel fournit déjà chiffrement, anti-rejeu réseau et authentification de la
clé WireGuard. L'API applique `require_peer` avant la vérification ML-DSA : elle
résout l'adresse source réelle vers l'unique VIP `/32` admise, sans consulter
aucun header proxy, puis obtient **sa** clé WireGuard. La clé
`client_wg_public_key` du corps est comparée à ce pair ; elle ne sert jamais de
clé de recherche. La clé gateway est comparée à l'identité locale. Enfin, le
certificat PQ, son empreinte admise et la signature sont vérifiés. Le retrait
engage donc les clés WireGuard **et** ML-DSA du client au lieu de seulement
prouver l'identité de négociation sur un second canal public.

Il n'y a ni `server_challenge`, ni horodatage. WireGuard rejette les paquets
réseau rejoués ; au niveau applicatif, `installed_transaction_id` rend une
ancienne commande inoffensive. La gateway ne retire le slot que si cet
identifiant est le propriétaire `committed` courant. Un identifiant ancien, un
slot vide ou `configured_static`, et une commande arrivée pendant `preparing`
sont le même no-op idempotent. L'abandon d'une transaction `preparing` relève
de sa garde de rollback et de la fermeture de sa connexion QUIC, pas d'un
second message.

Le traitement prend le sérialiseur générationnel du pair défini au §11.1 et
respecte l'ordre « plan de données d'abord, état ensuite ». La réponse HTTP est
un `204 No Content` uniforme, émis seulement après le traitement, mais Orion ne
fonde aucune décision dessus : changer le PSK peut rendre la réponse
intransportable sur la session WireGuard qui vient de porter la requête. Il
attend au plus deux secondes, journalise « demandé » si la réponse se perd, puis
zéroïse sa copie et démonte l'adaptateur dans tous les cas. La gateway
journalise seule le retrait effectivement appliqué, et le retrait qui échoue.

Une gateway sans service de négociation (`key_negotiation_port` absent) ne
peut tenir aucun slot `ml_kem` : elle n'a rien à retirer. Après `require_peer`,
elle répond `204` à tout corps lisible de la bonne version, sans comparer les
clés ni vérifier le certificat et la signature, et journalise la commande
ignorée : un client qui l'envoie est configuré pour un service qu'elle ne fait
pas tourner.

Les statuts HTTP sont bornés et ne révèlent jamais l'état du slot :

| Statut | Cas |
| --- | --- |
| `204` | commande authentifiée, qu'elle ait retiré le propriétaire courant, produit un no-op ou échoué sur une panne qui dépend du slot — écriture du plan de données, génération du pair épuisée (§11.1) — ; l'échec est journalisé ; sans service de négociation, tout corps lisible de la bonne version |
| `400` | JSON ou version de protocole invalide |
| `401` | source non résolue vers un pair admis |
| `403` | identité du corps, certificat ou signature refusés |
| `413` | corps supérieur à 32 Kio |
| `415` | mutation sans `Content-Type: application/json` |
| `500` | panne qui ne dépend pas de l'état du slot : horloge de la gateway illisible |

Le `release` reste donc **best-effort**. Un poste qui s'éteint brutalement, un
réseau qui tombe ou un processus tué n'en envoient aucun ; le PSK reste alors
posé jusqu'à sa récupération par vieillissement du handshake, son remplacement,
sa révocation ou son échéance. Voir
[§12.4](#124-récupération-dun-slot-sans-client).

### 7.6 Renouvellement dans le tunnel

Le renouvellement d'un PSK `ml_kem` déjà committé rejoue la **transaction v5
inchangée** (challenge, requête signée, réponse, confirmation, commit) : mêmes
messages, mêmes transcriptions signées, même ALPN. Seul le chemin réseau
diffère de la première négociation.

- **Adresse.** Orion s'adresse à `<hôte de heliosd_url>:<port de négociation>`.
  L'hôte est validé comme pour le `release` du [§7.5](#75-libération-signée-dans-le-tunnel) :
  adresse littérale comprise dans les `AllowedIPs`, aucune résolution DNS. Le
  port est celui de l'endpoint de négociation du profil ; `server_name` et tous
  les épinglages restent ceux du profil.
- **Socket.** La socket QUIC est liée à la VIP du client. La socket de la
  première négociation, épinglée hors du tunnel, ne peut pas servir ici. Sans
  `heliosd_url` valide, aucun renouvellement n'est tenté : l'échéance mène au
  chemin de reconnexion existant.
- **Classement par la gateway.** Une connexion dont l'adresse source est la VIP
  d'un pair admis (`/32` IPv4 ou `/128` IPv6) est une connexion de tunnel. Elle
  n'est acceptée que si le pair de cette VIP est exactement celui que mTLS a
  résolu depuis l'état de confiance (la clé WireGuard de la requête ne sert
  jamais de clé de recherche), si son slot est **committé en `ml_kem`**, et si
  le mode demandé est `ml_kem`. Tout autre cas reçoit l'erreur publique
  générique du [§5.3](#53-erreurs-publiques), sans rien révéler de l'admission.
  Le chemin dans le tunnel ne peut donc ni amorcer un premier PSK ni abaisser le
  mode ; le plancher du [§14](#14-plancher-anti-downgrade) est vérifié comme
  ailleurs. Une source usurpée depuis le WAN n'aboutit pas : la réponse part
  dans le tunnel vers le vrai pair.
- **Aucun repli vers le port public.** Un renouvellement qui échoue est retenté
  dans le tunnel ; il n'emprunte jamais le port public, qui reste réservé à
  l'établissement initial et à la reconnexion. Une exception, décidée **avant**
  toute tentative : lorsque la MTU appliquée à l'adaptateur est sous 1228
  (gateway IPv4 dans le tunnel) ou sous 1248 (IPv6), le renouvellement,
  automatique ou manuel, est une renégociation complète sur le port public,
  l'adaptateur restant monté. Le chemin est choisi de nouveau à chaque
  tentative d'après le même critère : un renouvellement sur lien étroit qui
  échoue est retenté sur le port public, selon le calendrier du
  [§12.3](#123-politique-de-renouvellement). L'exception exige l'adresse de la
  gateway dans le tunnel en littéral (`heliosd_url`) ; un nom d'hôte ou
  l'absence de `heliosd_url` laisse le renouvellement dans le tunnel. Côté gateway, l'origine publique et le
  remplacement atomique du [§12.2](#122-cycle-de-vie-du-psk) ne changent pas.
- **Pare-feu.** Le port de négociation est ouvert en entrée (et la sortie
  correspondante) sur chaque interface WAN **et** sur `wg_iface`, nulle part
  ailleurs. Le ruleset reste construit en entier puis appliqué atomiquement.

La transaction, la réservation de génération, le slot `preparing` et le
rollback sont ceux du [§11](#11-états-rollback-et-point-de-non-retour) : le
remplacement d'un slot committé y est déjà défini. La connexion QUIC traverse la
micro-coupure du [§12.3](#123-politique-de-renouvellement) grâce à son délai
d'inactivité de 50 s et se ferme après le commit.

Le budget par identité du [§4.5](#45-délais-et-limites) s'applique comme sur le
port public. Le comportement du noyau et de WireGuard-NT face à la
réinitialisation du pair, et la règle de pare-feu réelle sur `wg_iface`, ne sont
pas mesurés : ils relèvent du [§20.2](#202-ce-qui-exige-les-machines-cibles).

## 8. Authentification des messages

| Couche | Fonction |
| --- | --- |
| TLS 1.3 mTLS | authentifier le canal et chiffrer le transport |
| certificat PQ | lier une clé ML-DSA-87 à une clé WireGuard |
| signature requête | authentifier le choix, le matériel client et **la gateway visée** |
| signature réponse | authentifier le ciphertext et le résultat gateway |
| signature confirmation | autoriser le commit de la transaction `preparing` |
| signature commit | authentifier l'accusé final |
| transport WireGuard du `release` | prouver que la commande vient du pair dont la VIP est admise |
| signature du `release` | lier le retrait à l'identité PQ cliente, au propriétaire du slot et à la gateway visée |

Les signatures ML-DSA utilisent une sérialisation binaire dédiée. Le JSON ne
sert jamais de message signé.

Elles emploient **ML-DSA pur** de FIPS 204, jamais HashML-DSA. Le paramètre
externe `ctx` est non vide et vaut exactement le domaine ASCII du type, sans
NUL final, normalisation ni encodage de longueur :

| Type | `ctx` ML-DSA-87 exact |
| --- | --- |
| certificat PQ v2 | `helios-key-negotiation-pq-certificate-v2` |
| requête v5 | `helios-key-negotiation-pq-request-v5` |
| réponse v5 | `helios-key-negotiation-pq-response-v5` |
| confirmation v5 | `helios-key-negotiation-pq-confirmation-v5` |
| commit v5 | `helios-key-negotiation-pq-commit-v5` |
| libération in-tunnel v5 | `helios-key-negotiation-pq-in-tunnel-release-v5` |
| invitation d'enrôlement v5 | `helios-key-negotiation-enrollment-invitation-v5` |
| demande d'enrôlement v5 | `helios-key-negotiation-enrollment-request-v5` |
| document `.orion` v5 | `helios-key-negotiation-orion-document-v5` |
| admission signée (ADR-010) | `helios-key-negotiation-admission-v5` |
| réponse du guichet (ADR-010) | `helios-key-negotiation-enrolment-answer-v5` |
| dépôt de code d'appareil (ADR-011) | `helios-key-negotiation-code-deposit-v5` |

Le message `M` conserve ce même domaine comme préfixe : `ctx` et le préfixe
interne sont deux contrôles distincts. Les deux signatures d'un même type
emploient le même contexte quelle que soit la clé signataire, notamment
lorsque `CA-PQ` émet un certificat. Un `ctx` vide, celui d'un autre type ou une
signature HashML-DSA sont refusés. Une bibliothèque qui ne sait pas passer le
contexte externe est non conforme ; préfixer seulement `M` ne l'émule pas.

Les entiers sont big-endian. Les champs de longueur sont des `u32`. Un champ
optionnel est encodé par :

```text
0                         si absent
1 || len:u32 || bytes     si présent
```

Les chaînes sont les octets UTF-8 de leur représentation canonique définie au
§4.1.

L'encodage d'une clé WireGuard ou d'une empreinte dépend du type signé, donc du
domaine :

| Type | Clé WireGuard | Empreinte |
| --- | --- | --- |
| certificat PQ, requête, réponse | `text_key` | `text_hash` |
| libération dans le tunnel, invitation et demande d'enrôlement | 32 octets décodés, sans longueur | 32 octets décodés, sans longueur |
| document `.orion` | texte du JSON JCS signé (§15.3) | texte du JSON JCS signé (§15.3) |

```text
text_key(k)  = 44:u32 || base64(k)      44 octets ASCII, avec padding
text_hash(h) = 64:u32 || hex(h)         64 octets ASCII, minuscules
```

Les deux formes engagent la même valeur : la représentation canonique du §4.1
est unique, donc une clé ou une empreinte n'a qu'un seul texte signé. Deux types
n'emploient jamais le même domaine, donc une forme n'est jamais lue pour l'autre.
L'engagement HMAC est signé sous son texte hexadécimal de 64 octets dans
`optional(static_psk_commitment)`.

Les clés et signatures PQ sont signées décodées, à leur longueur normative ; le
préfixe `len` reste présent pour rendre tout changement de paramètres
incompatible par construction. Un parseur refuse les membres JSON dupliqués,
les nombres hors type et toute représentation non canonique avant de produire
les octets signés.

### 8.1 Certificat

```text
PQ_CERTIFICATE_DOMAIN
|| version:u16
|| serial:16
|| role:u8
|| len(subject):u32 || subject
|| len(issuer):u32 || issuer
|| text_key(wireguard_public_key)
|| len(ml_dsa_87_public_key):u32 || ml_dsa_87_public_key
|| not_before_unix:u64
|| not_after_unix:u64
```

Le domaine vaut `helios-key-negotiation-pq-certificate-v2`.

Le domaine change avec l'algorithme. Un certificat v1 ML-DSA-65 et un certificat
v2 ML-DSA-87 ne peuvent pas produire le même message signé, même par accident de
sérialisation.

### 8.2 Requête

```text
PQ_REQUEST_DOMAIN
|| protocol_version:u16
|| server_challenge:32
|| transaction_id:16
|| mode:u8
|| text_key(client_wg_public_key)
|| text_key(gateway_wg_public_key)
|| len(server_name):u32 || server_name
|| text_hash(gateway_certificate_fingerprint)
|| client_nonce:16
|| timestamp_unix:u64
|| optional(kem_public_key)
|| optional(static_psk_commitment)
|| text_hash(certificate_fingerprint)
```

Le domaine vaut `helios-key-negotiation-pq-request-v5`.

La signature couvre donc, en une seule structure : l'autorisation (challenge),
la destination (gateway attendue), la transaction, le mode, le matériel du mode,
l'identité WireGuard du client et son certificat. Aucun de ces éléments ne peut
être déplacé d'une requête à l'autre.

### 8.3 Réponse

```text
PQ_RESPONSE_DOMAIN
|| protocol_version:u16
|| transaction_id:16
|| server_challenge:32
|| selected_mode:u8
|| text_key(gateway_wg_public_key)
|| text_key(client_wg_public_key)
|| gateway_nonce:16
|| optional(kem_ciphertext)
|| confirmation_timeout_secs:u32
|| psk_lifetime_secs:u32
|| text_hash(certificate_fingerprint)
```

Le domaine vaut `helios-key-negotiation-pq-response-v5`.

### 8.4 Confirmation, commit et libération dans le tunnel

La confirmation est signée sur :

```text
PQ_CONFIRMATION_DOMAIN
|| protocol_version:u16
|| server_challenge:32
|| transaction_id:16
```

Le domaine vaut `helios-key-negotiation-pq-confirmation-v5`.

Le commit est signé sur la même forme, avec le domaine
`helios-key-negotiation-pq-commit-v5`.

Le `release` dans le tunnel est signé sur :

```text
PQ_IN_TUNNEL_RELEASE_DOMAIN
|| protocol_version:u16
|| installed_transaction_id:16
|| client_wg_public_key:32
|| gateway_wg_public_key:32
|| certificate_fingerprint:32
```

Le domaine vaut `helios-key-negotiation-pq-in-tunnel-release-v5`. Il diffère du
domaine du message QUIC retiré afin qu'aucune signature produite par l'ancien
chemin ne soit valide sur l'API interne. La réponse HTTP ne constitue pas un
objet cryptographique et ne porte aucune signature.

## 9. Algorithmes de clé

La v5 ne définit que `static_psk` et `ml_kem`. La valeur historique de
`classic` est réservée et refusée au décodage ; elle ne peut produire ni
requête, ni valeur de plancher, ni slot vide.

Cette interdiction porte sur le **protocole de négociation**, pas sur Orion.
Un profil Orion de type `classic` reste connectable à un hôte WireGuard non
Helios par le backend WireGuard ordinaire. Il n'ouvre pas de session QUIC, ne
présente ni certificat TLS/PQ de négociation, ne possède pas de plancher v5 et
ne passe jamais par ce parseur. Le même mot ne désigne donc pas un troisième
mode v5 : il désigne l'absence volontaire de participation au protocole.

### 9.1 Mode PSK statique

Le secret est fourni hors bande dans les deux configurations. Il ne circule
jamais dans le protocole.

#### Forme du secret

Un PSK statique est **exactement 32 octets** après décodage base64. Toute autre
longueur est un refus au chargement de la configuration, pas au moment de la
négociation : une gateway dont un pair porte un PSK mal formé ne démarre pas.

Sont explicitement interdits : mots de passe, phrases secrètes, UUID,
horodatages, valeurs dérivées de données humaines, sorties de PRNG non
cryptographiques, et toute valeur produite autrement que par le pipeline de
[§4.3](#43-exigences-sur-laléa). Ces interdictions ne sont pas toutes
vérifiables par le code — un PSK est 32 octets, quelle que soit leur origine.
Le code impose ce qu'il peut vérifier : la longueur exacte et le format. Le
reste est une exigence de génération, portée par l'outillage qui produit le
PSK, jamais par une saisie libre dans une interface.

#### Engagement lié à la transaction

La v4 envoyait `SHA-256(static_psk)`. Cette valeur est stable : elle identifie
le PSK à travers toutes les négociations. TLS la masque aujourd'hui, mais un
observateur qui déchiffrerait plus tard le transport classique ou accéderait à
un transcript applicatif pourrait corréler deux transactions comme utilisant le
même secret. La taille et l'aléa désormais imposés écartent la recherche
exhaustive hors ligne, mais pas cette corrélation.

La v5 remplace l'empreinte par un engagement lié à la transaction :

```text
static_psk_commitment =
HMAC-SHA-256(
  key  = static_psk,
  data = "helios-static-psk-commitment-v5"
      || transaction_id:16
      || client_nonce:16
      || server_challenge:32
      || text_key(client_wg_public_key)
      || text_key(gateway_wg_public_key)
)
```

`text_key` est défini au [§8](#8-authentification-des-messages).

La valeur est représentée en hexadécimal minuscule, 64 caractères.

Helios connaît les PSK statiques configurés pour ce pair. Il recalcule
l'engagement pour chacun et compare **en temps constant**. Un observateur, lui,
voit une valeur différente à chaque négociation et ne peut plus relier deux
transactions.

Le slot reçoit la valeur configurée telle quelle. Le mode `static_psk` garde
donc sa propriété de fond : compromettre le secret compromet toutes les
sessions, passées et futures. C'est la différence avec `ml_kem`, où chaque
négociation produit un secret neuf, et la raison pour laquelle `ml_kem` est le
plancher par défaut de toute admission.

### 9.2 Mode ML-KEM

Le protocole utilise ML-KEM-1024.

1. Orion génère une paire ML-KEM éphémère ;
2. Orion envoie la clé publique `kem_public_key` ;
3. Helios applique le contrôle d'entrée FIPS 203 puis encapsule vers cette clé ;
4. Helios envoie `kem_ciphertext` ;
5. Orion contrôle le ciphertext selon FIPS 203 puis décapsule ;
6. les deux parties obtiennent le même secret de 32 octets ;
7. les deux parties dérivent le PSK WireGuard.

La clé privée ML-KEM d'Orion est **zéroïsée immédiatement après la
décapsulation**, avant même la dérivation du PSK ([§16](#16-hygiène-mémoire)).
La gateway ne conserve aucune clé ML-KEM entre deux transactions.

## 10. Dérivation du PSK

Cette section s'applique au mode `ml_kem`. `static_psk` installe exactement le
secret configuré et ne le passe jamais dans cette dérivation.

`derive_negotiated_psk` est utilisée par les deux côtés en `ml_kem`.

Soit :

- `S` le secret partagé ML-KEM de 32 octets ;
- `C` le challenge gateway de 32 octets ;
- `T` l'identifiant de transaction ;
- `N_O` le nonce client ;
- `N_H` le nonce gateway ;
- `SN` le `server_name` de la gateway ;
- `K_O` le texte base64 canonique de la clé publique WireGuard client, 44 octets
  ASCII ;
- `K_H` le texte base64 canonique de la clé publique WireGuard gateway, 44 octets
  ASCII.

### 10.1 Extraction

```text
salt = C || T || N_O || N_H
PRK  = HKDF-Extract-SHA-512(salt, S)
```

Le sel mesure 80 octets. Il en mesurait 48 en v4 ; le challenge gateway est la
différence. Un secret dérivé est désormais lié à une autorisation que la gateway
a émise pour cette connexion précise.

### 10.2 Expansion

```text
info =
    "helios-key-negotiation-psk-v5"
    || protocol_version:u16
    || mode_security_level:u8
    || timestamp_unix:u64
    || len(SN):u16  || SN
    || len(K_O):u16 || K_O
    || len(K_H):u16 || K_H

PSK = HKDF-Expand-SHA-512(PRK, info, 32)
```

Les champs de longueur variable sont préfixés par leur longueur. Cela fixe les
frontières et évite toute ambiguïté de concaténation.

Le résultat est exactement la taille du slot `PresharedKey` WireGuard.

`mode_security_level` est le même octet que dans les messages signés et les
comparaisons de plancher :

| Mode | Valeur |
| --- | --- |
| `static_psk` | `0x01` |
| `ml_kem` | `0x02` |

`0x00` et les valeurs autres que `0x01` et `0x02` sont réservées et refusées.

Les deux côtés utilisent exactement le `timestamp_unix` reçu dans la requête. La
gateway ne le remplace pas par son heure locale ; son horloge sert seulement au
contrôle de fraîcheur.

Les longueurs `u16` de `SN`, `K_O` et `K_H` sont propres à HKDF ; la borne DNS de
`SN` et la taille fixe des clés rendent la conversion totale. Les sérialisations
signées utilisent des longueurs `u32`.

Le ciphertext n'est pas ajouté à `info` : il est déjà lié au secret ML-KEM et à
la signature de la réponse.

Le PSK est tenu dans un conteneur à effacement mémoire. Il n'est jamais écrit
sur disque.

## 11. États, rollback et point de non-retour

La v4 tenait deux sémantiques à la fois : elle produisait un commit signé, puis
gardait la possibilité de restaurer l'ancien slot si l'accusé n'était pas livré.
Un client pouvait donc détenir un commit valide face à une gateway qui avait
déjà tout défait. La v5 choisit.

**Le commit signé est le point de non-retour.** Il n'existe aucun rollback
après son émission.

### 11.1 États gateway

Chaque pair possède une génération runtime `u64`, incrémentée avant toute
mutation logique de son slot : la réservation d'une préparation et le commit
sont chacun une mutation et chacun l'incrémente. Son débordement est une erreur
ferme de service, jamais un retour à zéro. La génération n'a pas besoin de
survivre au redémarrage : celui-ci vide tous les slots négociés et annule toutes
les transactions.

Si le compteur est épuisé au moment d'une révocation, le retrait reste
prioritaire : l'état devient terminal `revoked` sans retour à zéro, le candidat,
le précédent, les réservations et le PSK statique retenu en mémoire sont détruits,
et une erreur ferme est rapportée. Le compteur reste à sa valeur maximale ;
aucune réadmission ni écriture backend décidée par une ancienne transaction ne
peut le réutiliser. Une réconciliation de plusieurs pairs continue de retirer
les autres pairs après avoir rapporté cette erreur.

La transition de révocation et l'effacement du cache PSK runtime sont une seule
étape sans point d'annulation intermédiaire : les verrous nécessaires sont
acquis avant la mutation. Une réadmission ne réutilise jamais la baseline de
l'ancienne admission : le retrait d'un pair est enregistré à la publication de
la configuration qui le retire, et son slot est révoqué, son cache PSK effacé,
avant que toute requête de ce pair soit servie ou, faute de requête, au plus
tard au balayage de récupération suivant, de sorte qu'un retrait suivi d'une
réadmission repart d'un slot vide même sans négociation ni balayage entre les
deux. À la réservation d'une préparation, le mode minimal et les PSK courants
sont relus sous le sérialiseur du slot ; les attentes de verrous précèdent la
prise de propriété et l'enregistrement anti-rejeu.

| État | Données minimales | Slot |
| --- | --- | --- |
| `empty` | `generation` | aucun propriétaire transactionnel ni PSK `ml_kem` |
| `configured_static` | `generation` | PSK statique de configuration, sans propriétaire transactionnel ; atteint au commit d'une négociation `static_psk` |
| `committed` | `generation`, `transaction_id`, instant de pose | PSK `ml_kem` propriétaire et définitif |
| `preparing` | `generation`, transaction candidate, état précédent, observation WireGuard initiale | candidat réservé, puis posé ; précédent conservé seulement pour rollback |
| `revoked` | `generation` | pair retiré ; état terminal jusqu'à une nouvelle admission locale |

Tout slot naît `empty`, y compris celui d'un pair `static_psk` : son PSK
statique de configuration est tenu comme baseline et posé au plan de données
sans transaction. Le slot ne devient `configured_static` qu'au commit d'une
négociation `static_psk`. Un slot `empty` n'implique donc pas l'absence de PSK
au plan de données.

`preparing` remplace l'ancien nom `active`. Dès la réservation, avant toute
écriture backend, le candidat est le propriétaire logique du slot ;
l'identifiant précédent ne désigne plus que la donnée de rollback. Une seule
transaction peut être `preparing` par pair.

Toutes les opérations qui peuvent modifier le pair passent par **le même
sérialiseur, qui couvre au moins la clé WireGuard du pair** : nouvelle
négociation, confirmation, timeout, fermeture QUIC, `release` reçu dans le
tunnel, échéance, récupération par vieillissement, hot-reload et révocation.
La clé de sérialisation est celle du pair authentifié par TLS, jamais une
valeur choisie avant authentification. Une implémentation peut employer un
acteur ou un verrou, par pair ou commun à tous les pairs (une exclusion plus
large que la clé est admise), mais toute écriture backend est validée par un
compare-and-swap sur la génération réservée. Une opération devenue obsolète ne
touche plus le backend.

Les priorités sont normatives :

1. `peer remove` retire le pair du plan de données, puis révoque son slot : il
   incrémente la génération, passe en `revoked`, détruit candidat et précédent
   et efface le cache PSK runtime. Le retrait est enregistré à la publication de
   la configuration qui retire le pair ; la révocation du slot a lieu avant que
   toute requête de ce pair soit servie, donc avant toute réadmission
   effective. Aucun rollback antérieur ne peut recréer le pair : la génération a
   été incrémentée, et la garde de la priorité 5 en fait un no-op.
   Une demande de pose porte l'admission du pair sous laquelle elle a été
   décidée (réservation du slot, ou vérification d'admission du
   provisionnement) ; elle est refusée si une configuration publiée a retiré
   le pair depuis.
   Une publication qui conserve la clé WireGuard d'un pair mais change son
   identité d'admission vaut, pour ce pair, retrait puis réadmission.
   L'identité d'admission est l'identifiant d'admission `admission_id` et le
   couple d'épingles `key_negotiation_certificate_sha256` et
   `key_negotiation_pq_certificate_sha256`, comparés après l'adoption du
   point 4 : changer l'un d'eux, ou ajouter des épingles à un pair qui n'en
   avait pas, la change. L'identifiant est tiré à chaque admission (128 bits
   aléatoires, publics, écrits dans `network.toml`) : un retrait suivi d'une
   réadmission sous les mêmes certificats se distingue ainsi d'un fichier
   inchangé. Un pair écrit à la main, ou admis avant cet ajout, n'en a pas. Un
   fichier relu qui l'omet garde celui en cours, comme pour une épingle ; un
   corps de `POST /api/network` ne le choisit jamais. Rien d'autre n'est
   comparé : le nom, le keepalive, les adresses, le drapeau `admin`, le PSK statique et le
   plancher de mode ne la changent pas. Le pair est retiré du plan de données
   avant d'y être reposé sans PSK, son slot est révoqué et son cache PSK
   runtime effacé. Seule exception : un PSK statique neuf, au sens du point 4,
   fourni par la source de la publication (fichier ou requête), est posé avec
   la nouvelle identité. Quand la nouvelle identité fait tomber un PSK en
   cours, y compris répété par la source, un avertissement nomme la clé
   publique du pair ; `POST /api/network` ne le refuse pas pour autant.
   Quand le registre de certificats a une fiche pour la clé, lui seul détermine
   les certificats acceptés. De nouvelles épingles que cette fiche contredit
   (fiche révoquée, ou aucune de ses générations n'est ce couple) sont donc
   **refusées** : elles couperaient le pair en laissant son ancien certificat
   valable. `POST /api/network` répond `409` sans rien écrire. Pour un fichier
   relu, le pair garde ses épingles en cours et le reste de la publication est
   appliqué, retraits compris ; le journal nomme le pair en erreur. Pour changer
   l'identité : renouveler le certificat, ou le révoquer, retirer le pair et
   l'admettre de nouveau (après un retrait, `peer add` exige
   `--allow-readmission`, §15.2). Une réadmission par `peer add` remplace la fiche :
   déjà enregistrée ou encore en attente, elle n'est pas un changement refusé.
   `peer add` la met en attente avant d'écrire `network.toml` ; si le fichier
   n'a pas été écrit, l'admission qu'il venait de mettre en attente est
   retirée.
   La fiche survit au retrait du pair : un pair ajouté par `POST /api/network`
   ou par un fichier relu lui est comparé de même. Sous des épingles qu'elle
   contredit, il n'est pas admis : `409`, ou, pour un fichier relu, il est
   laissé hors de la publication, comme un pair ajouté qui porte une épingle
   qu'un autre garde, et le reste est appliqué. Tant que `network.toml` le
   déclare autrement que la configuration courante, l'API refuse toute autre
   modification, sauf la révocation : y mettre les épingles de ses certificats
   actuels (impossible si la fiche est révoquée), ou le retirer et l'admettre
   de nouveau par `peer add --allow-readmission`. Le journal le dit.
   Les épingles d'avant un renouvellement promu sont celles d'une génération
   que la fiche n'a plus : un pair retiré puis rétabli avec sa ligne est alors
   refusé, et il faut `peer add --allow-readmission` (comportement décidé par le responsable,
   `DEC-26`).
   Limite : un renouvellement n'écrit pas `network.toml`. Rejouer `peer add`
   sur un pair qu'il déclare (ajout de l'IPv6 compris) exige donc les épingles
   de sa ligne et les certificats qu'elles nomment, non les certificats
   renouvelés ; sans eux, `peer remove` puis `peer add --allow-readmission`
   avec les certificats actuels.
   Le refus survit au redémarrage (`DEC-26`). La fiche porte pour cela une marque
   durable, `pins_refused`, écrite avec le registre : posée au retrait du pair,
   ou au démarrage suivant si le démon était arrêté, et quand une publication
   laisse hors un pair ajouté pour ses épingles. Au démarrage, un pair marqué que
   sa fiche contredit n'est pas admis, et le journal le nomme : la règle est la
   même qu'à chaud. La marque est levée quand une publication ou un démarrage
   admet le pair sous des épingles que la fiche accepte, ou par une réadmission
   `peer add` en attente ; une admission enregistrée remplace la fiche, donc la
   marque.
   Au démarrage, rien d'autre n'est comparé : un renouvellement n'écrit pas
   les épingles, et les comparer couperait tout pair renouvelé. Reste donc
   admis après un redémarrage un pair gardé sous ses anciennes épingles : le
   registre décide de ses certificats, comme avant. Un fichier `network.toml`
   absent ne marque personne ; un fichier lisible mais amputé de pairs marque
   ceux qui n'y sont plus, car rien ne le distingue de leur retrait. Leur
   remise au fichier avec leurs certificats actuels lève la marque.
   Limites : un pair retiré puis remis pendant un même arrêt du démon n'est pas
   marqué, et est admis ; seuls les certificats de la fiche sont alors acceptés.
   Il en va de même d'un retrait publié par un démon qui ne sert pas la
   négociation de clé. Si le registre ne peut pas être écrit, ou si la
   synchronisation WireGuard échoue avant la marque, l'erreur est au journal, et
   la marque est redemandée à la publication suivante et au démarrage suivant,
   s'il a lieu sans le pair.
   Limite de retour arrière : `pins_refused` n'est écrit que posé, et un
   registre sans ce champ se lit comme non marqué. Une version de `heliosd`
   qui ne le connaît pas refuse un registre qui le porte : elle ne démarre
   pas, pour toute la gateway, et ne le réécrit pas. Tout pair retiré laisse une
   marque. Avant un retour arrière, retirer de `network.toml` les pairs à ne pas
   admettre, arrêter `heliosd`, puis ôter ce champ de chaque fiche qui le porte
   dans `certificates.json`.
   Une préparation dont l'identité a été résolue avant la publication qui
   retire le pair, ou change son identité, ne réserve rien après elle.
   La table scellée des PSK statiques (ADR-006 §4) est purgée des retraits
   que le démon applique à chaud. À la publication, après le plan de données,
   l'entrée d'un pair retiré, réadmis, ou dont une épingle existante est
   modifiée, est purgée ; aucune autre ne l'est, et le démarrage ne purge rien. Une écriture
   refusée maintient le retrait, est journalisée en erreur et retentée à
   chaque publication suivante, même après réadmission du pair, jusqu'à un
   succès. Ce nouvel essai est tenu en mémoire et ne survit pas à un
   redémarrage.
   Un pair retiré du plan de données parce que le pare-feu refuse la
   publication qui lui ajoute une épingle garde son entrée. Son retrait, sa
   réadmission ou une épingle modifiée, demandés ensuite, la purgent, même si
   le pare-feu refuse encore. Une épingle refusée puis omise ne revient pas :
   elle n'a jamais été en vigueur. Cette mise à l'écart est aussi tenue en mémoire :
   après un redémarrage, l'entrée d'un tel pair retiré entre-temps reste dans
   la table, scellée, et n'est donnée à aucune autre admission.
   Chaque entrée porte l'empreinte de l'identité d'admission pour laquelle son
   PSK a été enregistré. Au démarrage, une entrée d'une autre admission que
   celle en cours n'est jamais donnée au pair : retrait puis réadmission,
   épingle changée ou ajoutée, démon arrêté ou non. Le pair est alors posé sous
   une clé aléatoire que personne ne détient, jamais sous la clé nulle, et le
   journal le nomme en erreur. Il reste injoignable jusqu'à un PSK négocié, ou
   jusqu'à un `preshared_key` neuf écrit dans `network.toml` avant un
   démarrage. L'entrée n'est pas détruite : le fichier peut être une ancienne
   sauvegarde, et remis tel qu'il était il retrouve son PSK. La purger demande
   un retrait appliqué par le démon.
   Une table de l'ancien format, sans admission, reste lisible. Au premier
   démarrage chaque entrée est liée à l'admission du pair présent, et la table
   réécrite ; un pair qui porte déjà un `admission_id` a été admis depuis, et ne
   reçoit pas l'ancienne entrée. Un binaire antérieur ne lit pas la table
   réécrite : il la tient pour illisible, et bloque les pairs sans PSK.
   La table a plusieurs écrivains : `heliosd peer remove`, l'adoption des PSK
   au démarrage, la rotation d'identité (API et `init-identity --rotate`) et la
   purge du démon. Chacun tient, de sa lecture à son écriture, un verrou
   consultatif (`flock`) sur le fichier voisin `static-psk.hvlt.lock`, en 0600,
   ouvert sans suivre de lien, jamais supprimé ni renommé. L'attente est bornée
   à deux secondes ; à l'échéance la table n'est pas écrite : la purge est
   journalisée en erreur et retentée, la rotation refusée, `peer remove` retire
   le pair de `network.toml` et sort en erreur, et l'adoption est journalisée
   en erreur : les PSK du fichier y restent, et la table, lue sans verrou,
   fournit les autres ; aucun pair statique n'est posé sans PSK pour un verrou
   refusé ou une écriture refusée. La révocation dans `network.toml` n'attend
   jamais ce verrou.
   Quand la table existe et que l'identité présente au démarrage ne l'ouvre
   pas (corrompue, autre identité, identité absente), la gateway démarre mais
   ne sait pas quels pairs doivent un PSK : tout pair sans PSK en mémoire est
   posé sous une clé aléatoire que personne ne détient, jamais sous la clé
   nulle. Il reste injoignable jusqu'à la pose d'un PSK (négocié ou fourni) ou
   jusqu'au redémarrage sur une table lisible. `GET /api/status` porte alors
   `static_psk_table_unread` et, par pair, `psk_blocked`, sans clé, chemin ni
   texte d'erreur. `psk_blocked: true` désigne aussi un pair coupé au plafond
   de son PSK ([§12.3](#123-politique-de-renouvellement)). Une table lue peut
   porter pour un pair une valeur qui
   n'a pas la forme d'un PSK : ce pair seul est posé sous une telle clé, et
   porte seul `psk_blocked: true`, jusqu'à la pose d'un autre PSK. Les deux
   champs sont absents sinon. La console et `helios` montrent ces pairs
   comme bloqués, non comme sans PSK.
   Un pair dont le plancher est `ml_kem` et qui n'a aucun PSK en mémoire est
   toujours posé sous une telle clé, tirée de nouveau à chaque écriture :
   première admission, démarrage, retrait du PSK, candidat annulé sans PSK
   antérieur. Sa clé WireGuard seule n'ouvre donc jamais de tunnel. Il revient
   en négociant sur le port public ; aucun geste n'est attendu et il ne porte
   pas `psk_blocked`. La configuration en mémoire continue de dire « sans
   PSK ». Si l'aléa manque, l'écriture est refusée, jamais faite sans clé.
   Un pair `static_psk` ou WireGuard ordinaire sans PSK n'est pas concerné :
   il reste joignable avec sa seule clé.
   L'adoption au démarrage relit `network.toml` sous le verrou de la table,
   sans prendre celui du fichier : elle n'inscrit un PSK que pour un pair que
   le fichier déclare encore sous la même identité d'admission et avec la même
   valeur, et ne retire du fichier que les valeurs que la table tient. Le
   veilleur part de l'état du fichier relevé avant son chargement initial : un
   changement fait pendant le démarrage, un retrait en premier lieu, est
   appliqué. Une relecture ne remplace jamais l'identité de gateway en mémoire
   par un `wg_private_key` différent trouvé dans le fichier : un tel changement
   ne prend effet qu'au redémarrage, où une identité scellée l'emporte. Le
   démon en avertit l'opérateur à chaque relecture qui le trouve. Sans identité
   scellée, la clé du fichier est prise au redémarrage, et une table des PSK
   statiques scellée sous l'identité précédente ne s'ouvre pas.
   `POST /api/network` ne la remplace pas non plus : un corps dont le
   `wg_private_key` désigne une autre clé que l'identité en service (les
   octets sont comparés, en base64 comme en hexadécimal) reçoit `409`, sans
   rien écrire ni publier. Clé absente, vide ou identique : acceptée ; une
   gateway sans identité prend celle du corps. La rotation passe par
   `POST /api/gateway/wireguard-key`.
   Avec une identité en clair dans `network.toml`, `peer remove` cherche la
   table sous son verrou, et purge donc aussi celle qu'un démarrage est en
   train de créer ; avec une identité scellée, la commande ne purge rien et
   seule la purge du démon, à l'application du retrait, agit.
   L'API ne retire jamais de `network.toml` un `preshared_key` que le fichier
   porte pour un pair gardé sous la même identité d'admission : il peut n'être
   attesté nulle part ailleurs. Seule l'adoption au démarrage le retire, après
   avoir écrit la table. L'API n'y écrit aucun PSK tenu en mémoire.
   De même, l'API ne retire `wg_private_key` de `network.toml` que si le
   coffre scellé rend, relue, l'identité en service (au démarrage ou après
   une rotation) ; la présence d'un TPM n'en est pas la preuve. Sinon la
   valeur du fichier reste telle qu'écrite, et la clé tenue en mémoire n'est
   jamais ajoutée à un fichier qui n'en porte pas. Seule exception : un
   fichier qui n'est plus du TOML, réécrit par une révocation, reçoit
   l'identité que le démarrage y avait lue.
   Ce PSK du fichier l'emporte au redémarrage sur la table, même après un autre
   PSK fourni par l'API ; retirer la ligne à la main après un tel
   remplacement.
   La rotation d'identité ré-enveloppe la table, vide comprise. La table
   ré-enveloppée est d'abord écrite à côté (`static-psk.hvlt.next`), puis
   l'identité est scellée, puis ce fichier prend la place de la table. Après un
   échec ou un arrêt entre ces écritures, la table reste ainsi lisible sous
   l'identité en vigueur : au démarrage, ou à la purge ou rotation suivante, le
   fichier à côté remplace une table que l'identité n'ouvre pas ; au démarrage,
   il est supprimé si la table s'ouvre. `init-identity` refuse de créer ou de
   remplacer une identité quand une table existe qu'aucune identité présente
   n'ouvre.
   Limite connue : `init-identity --rotate` lancé démon en marche change
   l'identité scellée sous lui ; jusqu'à son redémarrage ses purges échouent,
   et ce redémarrage ne les rejoue pas.
   Limite connue : un pair retiré puis réécrit à la main tel qu'il était, sans
   que le démon ait vu le retrait, est indétectable : le fichier est le même. Il
   ne révoque rien et garde son PSK. De même si le fichier est réécrit sans
   `admission_id` entre deux sondages. Réadmettre par `peer add` l'évite.
   Limite connue : un changement fait avant le premier démarrage sur une table
   de l'ancien format, sans `admission_id`, n'est pas vu.
   Limite connue : quand le retrait et la réadmission tombent au démarrage, entre
   le chargement de `network.toml` et la première relecture du veilleur, l'ancien
   PSK, s'il était dans le fichier chargé ou encore dans la table quand
   l'adoption la lit, est posé pour le pair réadmis jusqu'à cette relecture, qui
   voit le nouvel identifiant et le retire. L'adoption ne l'inscrit pas de
   nouveau dans la table.
2. Un `release` reçu dans WireGuard retire seulement un état `committed` dont
   il nomme exactement le propriétaire. Pendant `preparing`, la commande est
   un no-op : seule la garde de rollback de la transaction peut restaurer
   l'état précédent. Un identifiant périmé, tout autre identifiant et tout
   `release` en `configured_static` sont également des no-op idempotents.
3. Une échéance ou une récupération ne s'applique jamais à un candidat
   `preparing`. Après commit, la preuve de handshake et l'instant de pose du
   candidat annulent toute échéance ou récupération en cours : les 24 heures et
   le volume se mesurent depuis cet instant ([§12.3](#123-politique-de-renouvellement)).
   Après rollback, l'âge et le volume de l'état restauré sont évalués dès la
   fin de la restauration, sans attendre un sondage : si l'échéance de 24
   heures, le plafond d'octets ou la récupération sont dus pour cet état, ils
   s'appliquent immédiatement, même si la connexion qui a demandé le rollback
   est détruite entre-temps. Sans lecture du plan de données à cet instant,
   seule l'échéance de 24 heures s'applique tout de suite : le volume et le
   silence demandent une observation et attendent le sondage suivant. Un
   effacement refusé par le plan de données attend lui aussi le sondage
   suivant.
4. Le hot-reload adopte les secrets et le plancher runtime comme l'exige
   `NetworkConfig::adopt_runtime_secrets_from` ; il ne remplace jamais un slot
   par la vue expurgée du fichier.
   Le plancher et les épingles sont de nouveau adoptés à l'application, puis
   au moment de publier, selon la même règle, contre la configuration courante
   de cet instant : une publication construite ou appliquée avant qu'ils soient
   relevés ne les abaisse pas en mémoire.
   L'API les réadopte aussi avant d'écrire `network.toml`, en tenant la
   configuration courante en lecture : sa publication ne les abaisse pas non
   plus dans le fichier, donc au redémarrage
   ([§14](#14-plancher-anti-downgrade)).
   Toute publication, hot-reload ou API, porte l'état d'admission lu avec la
   configuration dont elle est construite. Pour un pair retiré depuis cette
   lecture, les PSK qu'elle porte sont ignorés : vaut celui de la
   configuration courante, ou aucun.
   La gateway compte aussi en mémoire les écritures du PSK de chaque pair :
   pose, effacement, `release`, restauration (même refusée), annulation d'une
   pose refusée et publication. Ce compte est distinct de l'état d'admission :
   il ne fait refuser aucune demande de pose. Une publication porte les comptes
   lus avec sa configuration ; pour un pair dont le compte a avancé depuis,
   elle garde le PSK de la configuration courante, et journalise un
   avertissement si le sien différait.
   Exception : un PSK neuf que la source (fichier ou requête) fournit
   elle-même est une décision de l'opérateur. Neuf veut dire différent de
   celui en cours, à sa lecture comme à son application, et jamais tenu par ce
   pair depuis le démarrage.
   La gateway retient à part, par empreinte, le dernier PSK statique fourni
   pour le pair sous son identité courante : celui avec lequel elle démarre
   (fichier ou table scellée), puis chaque PSK neuf qu'une publication
   applique. La source qui le répète, à identité inchangée, ne demande aucun
   changement : le PSK en cours reste, sans avertissement, et
   `POST /api/network` l'accepte. S'il n'y a plus de PSK négocié en cours
   (slot vidé par un `release`, une échéance ou une récupération, ou ancien
   PSK statique remis par une restauration), il est reposé, comme au
   redémarrage.
   Tout autre PSK fourni que le pair a tenu puis remplacé, plus ancien que ce
   dernier ou négocié, n'est pas appliqué : le PSK en cours reste. Sous une
   nouvelle identité il n'y en a aucun, le dernier statique compris, et de
   même à la réadmission du pair, qui est alors posé sans PSK statique ; le
   dernier statique est oublié avec l'identité, et les lectures suivantes ne
   le reposent pas. Un avertissement nomme la clé publique du pair et demande
   un PSK neuf. Un redémarrage ne reprend qu'un PSK encore écrit dans
   `network.toml` : celui d'une requête d'API n'y est jamais écrit.
   `POST /api/network` refuse un tel PSK par `409` avant toute écriture, en
   nommant le pair et sans citer le PSK ; l'orchestrateur garde la même règle
   pour ce qui change entre cette réponse et l'application. Un PSK fourni pour
   un pair retiré depuis la lecture est écarté lui aussi, avec un
   avertissement.
   Quand une requête d'API fournit un PSK pour un pair, la valeur différente
   que `network.toml` porte pour lui est notée comme déjà tenue, avant
   l'écriture : écrite à la main et jamais appliquée, elle ne remplace donc pas
   le PSK fourni à la relecture suivante. Elle reste dans le fichier. La marque
   étant posée avant l'écriture, si celle-ci échoue ou si le PSK fourni est
   écarté, la valeur du fichier reste refusée en 409 jusqu'au redémarrage.
   Pour cela la gateway garde en mémoire des empreintes SHA-256, jamais
   journalisées ni persistées, conservées au retrait du pair : sans limite pour
   le premier PSK remplacé depuis le démarrage et pour ceux qu'une publication
   a fournis ou remplacés, et les 64 dernières pour les autres. Ceux-là sont
   négociés, jamais persistés : aucune source ne les rapporte.
   Limite connue : cet historique est perdu au redémarrage, où le PSK du
   fichier est adopté, même ancien.
   Un PSK neuf s'applique, y compris sur un candidat posé, et une restauration
   demandée ensuite repose ce PSK au lieu du précédent, jusqu'à la pose d'un
   nouveau candidat ou un `release`. La négociation en cours n'obtient plus de
   handshake sous son candidat.
   Limites connues : si ce handshake a déjà eu lieu, la confirmation commite
   un candidat que la gateway ne pose plus, et les handshakes échouent jusqu'à
   une renégociation. Un PSK de l'opérateur publié entre la réservation d'une
   préparation et la pose de son candidat est recouvert par cette pose, puis
   remplacé par le précédent au rollback. Le `release`, l'échéance ou la
   récupération d'un slot `committed` l'effacent comme le PSK du slot. Dans ces
   cas, il reste le dernier PSK statique fourni : le fournir de nouveau (une
   réécriture du fichier qui le porte suffit) le repose s'il n'y a pas de PSK
   négocié en cours. Si le précédent remis est un PSK négocié, la répétition
   est sans effet et sans avertissement : fournir un PSK neuf.
5. Un rollback n'est exécuté que si l'état est encore `preparing` avec la même
   génération et la même transaction. Sinon il est un no-op.

L'état « `committed`, accusé non livré » de la v4 disparaît. Les données de
restauration sont détruites au moment où le commit est signé, et non après une
livraison qu'on ne peut de toute façon pas garantir.

### 11.2 Ordre des opérations au commit

L'ordre est normatif :

1. retrouver la transaction `preparing` et vérifier sa génération ;
2. vérifier la signature de la confirmation, le challenge et la transaction ;
3. interroger le backend gateway et exiger une valeur brute de dernier
   handshake WireGuard strictement postérieure à la référence relevée une fois
   la pose du candidat acquittée, avant la réponse au client ;
4. relire la confiance du client (validité du certificat à l'instant,
   révocation, épingles et ancres en vigueur), puis élever le plancher si le
   mode est plus fort, et **persister le plancher et attendre la
   synchronisation disque** ;
5. signer le commit — point de non-retour ;
6. détruire les données de restauration et, en incrémentant la génération,
   passer en `committed` pour `ml_kem` ou `configured_static` pour `static_psk` ;
7. envoyer le commit ;
8. fermer la connexion QUIC après la fin d'écriture du flux.

L'observation WireGuard n'est pas comparée à l'horloge système : elle compare
deux valeurs brutes du dernier handshake, lues au backend, sans séquence ni
compteur supplémentaire. Côté gateway, le contrôleur mémorise la valeur brute du
dernier handshake une fois la pose acquittée par le plan de données, sous le
verrou du slot et avant de répondre au client. Une référence relevée avant la
pose laissait une fenêtre — dérivation, signature, attente du plan de données —
où un handshake de routine fait avec l'**ancien** PSK passait pour la preuve du
candidat (constat `ETAT-03` de la vérification formelle, 5 décembre 2026).
Relevée après la pose, la référence ne peut plus être dépassée que par un
handshake fait avec le candidat : l'ancien PSK n'est plus dans le slot, et le
client ne connaît pas le candidat avant la réponse. Si cette lecture échoue, la
pose est défaite. Le commit exige une valeur brute strictement supérieure à
cette référence. Une correction d'horloge peut provoquer un faux négatif et donc
un rollback sûr ; elle ne peut pas fabriquer une preuve. Côté Orion, la même
comparaison porte sur la référence qu'Orion établit lui-même, selon la règle de
l'état initial ci-dessous.

**Règle de l'état initial.** La référence prend l'une de deux valeurs qui ne se
confondent jamais : « aucun handshake », quand le backend rapporte pour ce pair
qu'aucun handshake non nul n'est enregistré, et « inconnue », quand le backend
ne peut pas la rapporter. Elle est fixée ainsi des deux côtés.

- Gateway : la référence est lue en direct sur le backend, après
  l'acquittement de la pose et avant de répondre. « Aucun handshake » signifie
  qu'aucun handshake n'était enregistré pour ce pair à cet instant : tout
  handshake non nul observé ensuite est postérieur à la pose et a utilisé le
  candidat.
- Orion : la référence est établie à la pose du candidat, et pas plus tard. Quand
  la pose (re)crée le pair avec le PSK candidat, le pair neuf n'a aucun
  handshake : la référence est « aucun handshake » à cet instant, sans relevé
  ultérieur. Sinon (pair mis à jour en place), elle est lue sur le backend
  juste après la pose, pair fixé **avec le PSK candidat posé**, avant d'attendre
  le handshake de preuve. Le renouvellement de slot suit le cas du pair
  recréé : il recrée le pair, la référence est « aucun handshake » à la pose.
  Un pair déjà fixé avec l'ancien PSK ne suffit pas : tant que le
  candidat n'est pas posé, la référence est inconnue. Tant que le pair n'est
  pas fixé, elle est inconnue aussi, et une référence inconnue fait échouer la
  preuve : Orion ne prend jamais une valeur non nulle quelconque pour la
  preuve, car elle pourrait venir d'un handshake antérieur à la pose ou fait
  avec l'ancien PSK. « Aucun handshake », pair fixé avec le candidat posé,
  admet le premier handshake non nul.

Un handshake apparu après la pose a nécessairement utilisé le candidat :
WireGuard mélange le PSK configuré dans chaque nouveau handshake. La gateway
ne fait donc plus confiance à la seule affirmation du client. La confirmation
signée autorise la transition ; l'observation locale prouve que le pair détient
aussi la clé privée WireGuard et le candidat.

La confiance du client est évaluée une première fois à la requête
([§13](#13-déroulement-nominal), étape 4), puis relue à l'étape 4 ci-dessus,
après l'attente de la preuve de handshake et immédiatement avant tout effet
durable, car la confirmation peut arriver jusqu'à 45 secondes plus tard et la
preuve peut en attendre autant : un certificat client expiré ou révoqué
entre-temps fait refuser le commit, avec le rollback conditionnel ci-dessous, et
ne peut pas committer. La relecture ne dépend pas de l'admission du pair, qui
est confrontée au slot séparément ([§11.1](#111-états-gateway)).

Tout échec avant que l'étape 5 ait produit une signature valide — y compris
l'échec de signature lui-même — déclenche le rollback conditionnel : le slot
précédent est restauré seulement si la génération et la transaction sont
toujours courantes. Un échec **après la signature réussie de l'étape 5** ne
retombe jamais sur le slot. Le tunnel reste armé côté gateway ; le client
renégociera si le commit ne lui parvient pas, et le remplacement atomique de
[§12.2](#122-cycle-de-vie-du-psk) remettra les deux bouts en phase.

La persistance de l'étape 4 ne modifie que le plancher de ce pair dans le
document `network.toml` lu à cet instant ; la configuration courante, qui peut
être plus ancienne que le fichier tant qu'une publication s'applique, n'y est
pas réécrite. Si le plancher doit monter et que le fichier ne porte plus ce
pair avec son identité PQ, avec les mêmes épingles, le commit est refusé
(`rejected`) sans écriture : un pair retiré ou réidentifié ne commite pas
([§11.1](#111-états-gateway), priorité 1). Les deux épingles du fichier sont
comparées à celles que la relecture de confiance de l'étape 4 a vues dans la
configuration courante, non au certificat qui négocie. Une exception : si la
configuration courante porte encore ces dernières, que le fichier porte ses
deux épingles et que le registre les contredit ([§11.1](#111-états-gateway)),
les épingles courantes restent en service et le commit n'est pas refusé pour
cet écart. Quand le plancher n'a pas à monter, le fichier n'est pas lu : le
commit n'est alors pas refusé, même si le fichier ne porte plus le pair ou
porte d'autres épingles. Un fichier illisible (TOML non analysable, plancher
inconnu) ou une écriture refusée refuse le commit qui doit élever le plancher.
La validation complète du fichier n'est pas rejouée : un fichier qu'elle refuse
pour une autre raison est édité et reste refusé, l'édition n'ajoutant ni ne
retirant aucun pair, sauf si son seul défaut était le plancher absent de ce
pair : il redevient valide et le veilleur l'applique.

Le commit tient la configuration courante en écriture pendant cette lecture et
ce renommage, et l'API la tient en lecture pendant qu'elle écrit le fichier :
les deux s'excluent.

Entre processus, les écrivains de `network.toml` (le commit, l'API, la
migration du plancher et le retrait des `preshared_key` au démarrage,
`peer add`, `peer remove`, `init-ipv6-prefix`) tiennent aussi, de la lecture à
l'écriture, un verrou consultatif (`flock`) sur le fichier voisin
`network.toml.lock`, avec les mêmes propriétés que celui de la table
([§11.1](#111-états-gateway)). Une écriture de la CLI n'est donc plus écrasée
par un commit préparé avant elle, ni un plancher relevé par une écriture de la
CLI. L'attente est bornée à deux secondes ; à l'échéance rien n'est écrit : le
commit est refusé (`internal`), la requête d'API échoue, la commande sort en
erreur, et le démarrage s'arrête s'il avait une migration à écrire. Si seul le
retrait des `preshared_key` au démarrage est refusé, les PSK restent dans le
fichier et en mémoire. Aucun chemin ne tient les deux verrous à la fois ; un
chemin qui le devrait prendrait d'abord celui de `network.toml`.

La révocation fait exception : `peer remove` et `POST /api/peers/revoke`
retirent le pair même sans le verrou, à l'échéance ou s'il ne peut pas être
pris. La révocation prime sur l'ordre des écritures : le détenteur du verrou
peut réécrire le pair. La commande sort alors en erreur, et la réponse de
l'API porte un champ `warning` en gardant son code de succès : arrêter le
détenteur, vérifier la liste des pairs et retirer de nouveau le pair s'il y
figure.

L'écriture sans verrou peut aussi écraser ce que le détenteur a écrit entre la
lecture et le renommage de la révocation : une admission, un plancher relevé
(par la CLI ou un commit) ou un autre retrait, qui n'est alors plus au fichier.
Les retraits de l'API s'excluent entre eux, avec ou sans le verrou, et chacun
construit et envoie sa publication à son tour : la publication d'un retrait
plus tardif ne remet pas un pair qu'un autre a retiré, y compris quand
`network.toml` ne peut pas être appliqué à chaud ou ne se charge pas ; s'il se
charge, elle écarte tout pair que le fichier ne déclare plus. Avec un fichier
non applicable à chaud, un pair ôté ou re-clé à la main dans le fichier est donc
coupé dès la première révocation. Les processus distincts (CLI, scripts,
édition à la main) restent exposés.

Le commit et l'API prennent le verrou du fichier avant celui de la
configuration courante : l'ordre inverse tiendrait la configuration pendant
l'attente du fichier, et un détenteur suspendu bloquerait tous ses lecteurs.
Limite connue : ils tiennent donc le verrou du fichier pendant qu'ils attendent
la configuration (et, pour le commit, pendant la relecture de la confiance) ;
une attente longue peut faire dépasser les deux secondes à un autre écrivain.

Le verrou ordonne les écritures, non leur contenu. Une modification par l'API
(`POST /api/network`, `POST /api/peers`) est donc refusée (`409`), sans rien
écrire, si, sous le verrou, la configuration courante n'est plus celle dont
elle est partie, ou si `network.toml` porte un changement que la gateway n'a
pas appliqué : elle ne peut pas annuler un retrait qu'elle n'a pas vu. Les
secrets et les planchers relevés par un commit ne comptent pas comme un
changement. Les noms des interfaces montantes, que la gateway suit seule, ne
comptent pas dans la comparaison avec `network.toml` ; ils comptent entre la
configuration dont la requête est partie et la configuration courante, et la
requête est alors refusée.
Avant de se construire, la requête attend au plus trois secondes que le
fichier soit appliqué.

`POST /api/network` remplace toute la configuration : il exige en plus la
version dont son corps est parti. `GET /api/network` la rend dans l'en-tête
`ETag`, et la requête la renvoie dans `If-Match`. C'est une empreinte de toute la
configuration sans ses secrets, interfaces montantes et planchers compris. Sans
elle, la réponse est `428` ; si la configuration a changé depuis cette lecture,
`409`. Rien n'est écrit dans les deux cas. Un corps préparé avant un retrait ne
peut donc pas réadmettre le pair.

`POST /api/peers/revoke` n'est jamais refusé pour cette raison. Il retire le
pair du fichier tel qu'il est, sans rien y changer d'autre, puis publie ce
fichier s'il est applicable à chaud, la configuration courante sans le pair
sinon. Un fichier absent ou qui n'est pas du TOML est réécrit depuis la
configuration courante. Un pair que `network.toml` admet et que la
gateway n'applique pas encore est retiré de même.

Quand le firewall refuse une publication, rien n'en est appliqué, sauf les
retraits : les pairs retirés ou admis de nouveau quittent le plan de données et
la configuration courante, et le journal le dit. Un pair ainsi retiré pour un
changement d'identité n'est rétabli qu'à la prochaine écriture de
`network.toml`, une révocation comprise, ou au redémarrage ; d'ici là, l'API
refuse toute modification, sauf la révocation. Une panne passagère du
firewall pendant un changement d'identité coupe donc un pair sain jusque-là :
comportement décidé par le responsable (`DEC-26`).

L'API publie dans l'ordre où elle écrit, et le veilleur lit et publie sous le
même verrou. Il n'attend un détenteur qu'une période : passé ce délai, il lit
sans le verrou. Il ne publie pas un fichier remplacé depuis qu'il l'a lu, et le
relit au passage suivant.

Limites connues :

- quand un autre programme garde le verrou au-delà de cette période, un retrait
  écrit et publié entre le dernier contrôle du veilleur et son envoi peut être
  suivi du fichier ancien : le pair retiré revient, sans son PSK, jusqu'au
  passage suivant, deux secondes plus tard, ou quatre si le verrou est toujours
  tenu ;
- une configuration écrite que la gateway n'a pas pu appliquer fait refuser
  les modifications suivantes par l'API, non les retraits : corriger le
  fichier, ou le réécrire à l'identique (`touch`) si la cause a disparu ;
- un nom d'interface montante modifié à la main et non encore relu est écrasé ;
- `scripts/network-bootstrap.sh` et `scripts/key-negotiation-setup.sh` prennent
  ce verrou par `flock(1)`, avec la même attente, et n'écrivent rien à
  l'échéance ; une édition à la main ou un autre script ne le prend pas.

La persistance du plancher précède la signature, et c'est délibéré. Un plancher
qui monte alors que le client ne verra jamais le commit reste **exact** : le
pair vient de prouver un handshake WireGuard à ce niveau, et c'est exactement ce
que le plancher enregistre — une capacité démontrée, pas une session réussie. Un
plancher qui ne monte pas parce qu'un crash est survenu entre la signature et
l'écriture est, lui, une perte de propriété de sécurité. Entre les deux erreurs
possibles, on choisit celle qui n'en est pas une.

Ce que cet ordre laisse ouvert — l'état des deux bouts quand le commit se perd —
est traité en [§11.5](#115-perte-du-commit--divergence-tolérée), et non passé
sous silence.

### 11.3 Causes de rollback

Helios restaure le slot précédent sur tout échec qui survient **avant** la
signature du commit, y compris l'échec de cette signature, et jamais après
([§11.2](#112-ordre-des-opérations-au-commit)). La liste suivante est
indicative, non limitative :

- la préparation échoue : tirage aléatoire, dérivation du matériau, signature
  de la réponse ou pose du candidat ;
- la réponse préparée ne peut pas être envoyée ;
- la lecture de la confirmation échoue ou la connexion se ferme, y compris
  pendant la préparation et pendant l'attente du handshake ; une fois le
  handshake prouvé, une connexion fermée n'arrête plus le commit (§11.5) ;
- la tâche de la connexion est détruite avant la signature du commit ;
- le délai de confirmation expire ;
- la transaction ou le challenge est invalide ;
- la signature de confirmation échoue ;
- la confiance du client ne tient plus au commit (certificat expiré ou
  révoqué, épingle ou ancre qui n'est plus en vigueur) ;
- le backend ne peut pas être lu, ou aucun nouveau handshake n'est observé par
  la gateway dans le délai ;
- la persistance du plancher échoue ;
- le commit ne peut pas être signé.

La restauration reste conditionnelle : si le slot a changé de génération ou de
transaction entre-temps, le rollback est un no-op
([§11.1](#111-états-gateway), priorité 5).

La restauration réinstalle le PSK précédent ou vide le slot ; elle réécrit le
PSK précédent que la pose du candidat ait commencé ou non. La pose comme la
restauration n'écrivent que le pair concerné (`configure_peer`), et un slot
vidé écrit, pour un pair de plancher `ml_kem`, une clé aléatoire que personne
ne détient (§11.1), et pour un autre une clé nulle, seule forme que le noyau
lit comme un effacement (sauf table non lue, §11.1 : clé aléatoire).
Après un rollback survenu une fois l'installation du candidat tentée, que la
pose ait abouti, échoué ou été annulée, le pair entre dans la période de repos
de dix secondes de §4.5 avant d'accepter une nouvelle pose.

Sur échec de l'écriture du PSK d'un pair, l'orchestrateur ne tente pas de
seconde écriture de lui-même et l'état du plan de données est incertain. Quand
c'est la pose d'un candidat qui échoue, il remet le PSK de sa configuration en
mémoire à la valeur d'avant la pose, puis la transaction réécrit le PSK
précédent. Si cette restauration échoue aussi, la sortie de la connexion la
redemande une fois ([§13](#13-déroulement-nominal), étape 4), sauf si la
connexion est détruite quand le processus n'a plus de runtime pour l'exécuter
(arrêt) ; si elle échoue encore, le slot reste `preparing`, comme dit plus bas.

La demande de restauration est marquée comme telle. Quand son écriture est
refusée, la configuration en mémoire de la gateway porte le PSK demandé, le
précédent ou aucun, et non le candidat qu'il remplaçait, même si une
publication l'y avait reporté entre-temps ; seul un PSK de l'opérateur publié
depuis la pose prend sa place
([§11.1](#111-états-gateway), point 4). Un rechargement ou une reconnexion
qui réécrit le pair depuis elle pose alors le PSK précédent. Cette règle ne
vaut que pour la restauration : un `release` refusé garde le PSK committé. Une
restauration décidée sous une admission retirée depuis est refusée sans rien
écrire.

Une publication construite pendant `preparing`, avant un commit ou avant un
`release`, et appliquée après, ne repose ni le candidat, ni l'ancien PSK, ni le
PSK relâché ([§11.1](#111-états-gateway), point 4).

Limite connue : si le propriétaire confirme après une restauration refusée, la
mémoire garde le PSK précédent : une réécriture ultérieure du pair le pose, et
les handshakes échouent jusqu'à une renégociation.

Un `release`, une échéance ou une récupération dont l'écriture échoue laisse le
slot inchangé : `committed`, sous la même transaction et la même génération. Le
`release` est répondu `204`, comme un no-op, l'échec étant journalisé
([§7.5](#75-libération-signée-dans-le-tunnel)) ; la gateway ne le rejoue pas d'elle-même ; un
nouveau `release` nommant la même transaction retente l'écriture. L'échéance et
la récupération sont retentées à la période d'observation suivante
([§12.4](#124-récupération-dun-slot-sans-client)), tant que leur motif reste dû.

Si l'écriture de restauration elle-même échoue, l'état du PSK au plan de
données est incertain, car il peut porter le candidat ou le précédent. Le slot
reste alors `preparing` et le pair reste réservé, en échec fermé : aucune autre
préparation n'est acceptée et le journal nomme la cause. La boucle de
récupération ([§12.4](#124-récupération-dun-slot-sans-client)) redemande la
restauration à chaque période d'observation, jusqu'à son acceptation ; une
échéance alors due s'applique aussitôt. Les autres sorties sont le commit prouvé
de son propriétaire avant cette acceptation, le retrait du pair suivi de sa
réadmission ([§11.1](#111-états-gateway), priorité 1) et le redémarrage de
`heliosd`.

### 11.4 Désynchronisation client/gateway

Un échec après la pose locale peut laisser le nouveau PSK côté Orion et le slot
précédent côté gateway. Les handshakes WireGuard échouent alors. Pendant les
essais, l'adaptateur reste monté et WireGuard rejette les paquets qui lui
arrivent. Ils lui arrivent tant que ses routes sont posées.

Une pose sur l'adaptateur monté qui porte déjà la clé privée, les adresses et les
préfixes du profil ne remplace que le pair, et règle la MTU seule si celle du lien
a changé : les routes ne bougent pas. Sinon Orion repose les adresses, ce qui
retire les routes. Sous Linux, seules les routes IPv4 partent (les routes IPv6
survivent à ce vidage, constaté), et Orion pose d'abord, à côté de
chaque route du tunnel et dans la même table, une route `unreachable` de dernier
rang, retirée quand la route du tunnel est revenue ou que le profil ne demande
plus ce préfixe. Entre les deux, et après une pose qui échoue, le trafic de ces
préfixes est refusé : il ne sort pas par l'interface physique. La pose suivante,
le retrait de l'adaptateur, la disparition constatée de l'interface et le
démarrage du moteur d'Orion retirent les routes de garde.

**Si Orion meurt.** L'interface et les routes de garde appartiennent au noyau et
survivent au moteur. Un second processus d'Orion, le gardien, lancé avant la
création de l'interface, les retire quand le moteur meurt.

**Conséquence.** Si le gardien n'a pas pu démarrer, ou s'il est tué de force avec
Orion, l'interface, ses routes et les routes de garde restent, et leurs préfixes
restent coupés. En tunnel complet, c'est tout le trafic hors réseaux locaux. Relancer
Orion ne retire que les routes de garde. Il faut se connecter puis se déconnecter,
redémarrer le poste, ou tout retirer à la main, en `root` ; une route de garde ne
nomme aucune interface, et supprimer celle-ci ne suffit pas :

```sh
ip link del orion0
ip route flush table all proto 171
ip -6 route flush table all proto 171
ip -6 route del unreachable default table 51820 proto 171
```

La deuxième commande sans `table all` ne vide que la table principale. La
dernière est nécessaire en tunnel complet IPv6 : `iproute2` (6.15, constaté) ne
vide pas la route IPv6 par défaut. La table est 51820, ou celle qu'affiche
`ip -6 route show table all proto 171`.

Ne pas fuir plutôt que ne pas bloquer : pour les routes de garde, le responsable a
accepté ce reste le 26 décembre 2026 (`ADR-001` §3 bis, règle 4).

Sous Linux, une famille dont les préfixes couvrent ensemble tout l'espace,
`0.0.0.0/1` et `128.0.0.0/1` par exemple, est routée comme sa route par défaut :
sans cela les paquets chiffrés repartiraient dans le tunnel. Les autres préfixes
de cette famille ne sont alors plus routés un à un : une route locale plus
précise l'emporte sur le tunnel, même pour un préfixe que le profil liste. La
même lecture vaut pour les résolveurs et pour l'alerte « IPv6 non capté » : une
famille couverte en entier, avec ou sans `/0`, compte comme capturée.

Limite connue : sous Linux, un tunnel partagé dont les préfixes couvrent
l'adresse de la gateway, sans couvrir la famille, ne reçoit aucune règle de
politique pour cette famille. Si aucune route locale n'y mène mieux que le
tunnel, les paquets chiffrés repartent dans celui-ci et aucun ne quitte le poste
(essayé sur le pilote noyau). Orion ne route pas autour : l'interface montée, il
demande au noyau par où sort un paquet vers la gateway, avant chaque essai de
négociation et après la pose de la vraie clé. Il ne négocie qu'avec les adresses
qui n'y passent pas, même si le tunnel est vivant ; une seule suffit. L'essai
échoue s'il n'en reste aucune, ou si l'adresse WireGuard passe par le tunnel. Le
message nomme le réseau en cause, et ce qui est capté le reste jusqu'au retrait
de l'interface. Si le noyau ne répond pas, rien n'est refusé. Sous un tunnel déjà
établi, un changement de réseau local n'est vu qu'à la prochaine négociation par
le port public ; pour un tunnel classique, à la connexion suivante.

Essayé sur le pilote noyau, dans un espace de noms réseau, pour le trafic IPv4,
en tunnel complet et partagé. La mort du processus l'est aussi, en tunnel complet :
tué une fois monté, puis en pleine pose. IPv6 et l'échec du pilote en cours de
configuration (simulé après elle) ne sont établis que par lecture ou simulation. Windows et macOS n'ont pas de
route de garde : quand les adresses doivent y être reposées, le trafic du profil
peut sortir un court instant par l'interface physique.

Orion tente trois négociations complètes, avec onze secondes entre les
tentatives : le repos de dix secondes armé après un rollback
([§4.5](#45-délais-et-limites), [§11.3](#113-causes-de-rollback)) refuse une
reprise plus précoce, et l'écart est celui du
[§12.5](#125-redémarrage-de-la-gateway). Une tentative complète pose un nouveau
PSK des deux côtés.

Après trois échecs, une connexion demandée par l'utilisateur est abandonnée :
Orion retire l'adaptateur et rend l'accès (ADR-001 §3 bis). Un tunnel établi
puis perdu garde le sien ; si son reçu ne prouve plus le PSK du pilote, Orion
renégocie de lui-même ([§12.5](#125-redémarrage-de-la-gateway)), dans la limite
de son budget ; ensuite, l'utilisateur doit se reconnecter.

### 11.5 Perte du commit : divergence tolérée

Le commit est le seul message dont la perte laisse les deux bouts dans des états
différents sans qu'aucun des deux ne soit en faute. Cette section dit exactement
lequel, parce qu'un protocole qui choisit un point de non-retour unilatéral doit
énoncer ce que ce choix coûte.

État immédiatement après la perte :

| | Gateway | Orion |
| --- | --- | --- |
| slot WireGuard | nouveau PSK, définitif | nouveau PSK, posé à l'étape 7 |
| handshake WireGuard | réussi | réussi — c'est la précondition de la confirmation |
| plancher | élevé et persisté | inchangé |
| verdict applicatif | négociation **réussie** | négociation **échouée** |

Le point important est la première ligne : **les deux PSK sont identiques et le
tunnel fonctionne**. La confirmation n'est émise qu'après un handshake WireGuard
réussi avec le nouveau slot ; à l'instant où le commit se perd, le plan de
données est déjà en phase. La divergence est un désaccord sur le verdict, pas
sur la clé.

Orion, ne recevant rien, épuise le délai et renégocie
([§11.4](#114-désynchronisation-clientgateway)). La nouvelle transaction pose un
PSK neuf des deux côtés et le désaccord disparaît. Le seul effet observable est
une reconnexion de quelques secondes là où le tunnel était déjà utilisable.

#### Pourquoi il n'y a pas d'accusé de commit

L'objection naturelle est d'ajouter un `commit_ack` signé par le client et de ne
persister le plancher qu'à sa réception. **Cette solution n'existe pas.** Elle
déplace l'incertitude d'un cran sans la supprimer : l'accusé peut se perdre à
son tour, et la gateway se retrouve à devoir décider si l'absence d'accusé
signifie « le client n'a pas reçu le commit » ou « le client a reçu le commit et
c'est son accusé qui manque ». C'est le problème des deux généraux, qui n'a pas
de solution par échange de messages — seulement des protocoles qui choisissent
lequel des deux bouts porte l'ambiguïté.

La v4 avait tenté de l'éviter en gardant le rollback ouvert jusqu'à la livraison
de l'accusé. Le résultat était pire : un client pouvait détenir un commit
signé, donc valide et vérifiable, face à une gateway qui avait déjà tout défait.
C'est précisément la double sémantique que la v5 supprime.

La v5 choisit donc : **la gateway commit unilatéralement, le client renégocie en
cas de doute.** Le côté qui porte l'ambiguïté est celui qui peut la résoudre
seul, en refaisant une transaction complète.

#### Le seul risque résiduel

Le plancher monte pour une session qu'Orion compte comme échouée. Si l'opérateur
décide ensuite de **redescendre** le mode du profil client — typiquement parce
qu'il croit que `ml_kem` a échoué alors que seul le commit s'est perdu — la
gateway refuse toute connexion suivante, avec `rejected` et sans motif sur le
fil.

Ce comportement est **voulu** : le cliquet anti-downgrade est conçu pour
n'obéir à aucun message réseau et pour n'être desserré que par une édition
locale de `network.toml` suivie d'un redémarrage. Un plancher qui redescendrait
parce qu'un paquet s'est perdu ne serait pas un cliquet.

La conséquence opérationnelle, elle, doit être outillée plutôt que subie :

- le journal gateway nomme l'élévation du plancher, le pair concerné et le mode,
  au moment où elle est persistée ;
- le journal nomme séparément l'échec d'envoi du commit, de sorte que la
  séquence « plancher élevé, commit non livré » soit lisible d'un seul coup
  d'œil ;
- `helios peer list` affiche le plancher courant de chaque pair, ce qui
  répond à la question « pourquoi ce client est-il refusé » sans avoir à lire
  `network.toml`.

Un refus `rejected` opaque sur le fil et un diagnostic complet au journal
protégé : c'est la même règle qu'en [§5.3](#53-erreurs-publiques), appliquée au
cas le plus susceptible de se produire en exploitation.

## 12. Fin de session et vivacité

### 12.1 Fermeture de QUIC

Après avoir vérifié le commit, Orion **ferme explicitement la connexion QUIC**
avec une fermeture applicative propre. La gateway libère les ressources de la
transaction et le permis de concurrence.

Cette fermeture n'a **aucun effet sur le slot PSK**. C'est l'inverse exact de la
v4, où elle en était le déclencheur.

Disparaissent avec elle :

- le keep-alive QUIC de 10 secondes ;
- le délai de vivacité de 35 secondes ;
- toute libération ou rollback de PSK déclenché par une fermeture de connexion ;
- la détention du lien par `VpnController`.

La vivacité du tunnel est désormais celle de WireGuard : le keep-alive
persistant configuré sur le pair, et le renouvellement de clés de session propre
à WireGuard. WireGuard renouvelle ses clés de session selon ses propres
temporisations ; il ne remplace jamais le PSK configuré, qui entre dans chaque
dérivation — y compris celles des rekeys, ce qui a des conséquences précises sur
le renouvellement d'un PSK
([§12.3](#123-politique-de-renouvellement)).

#### Le keep-alive n'est pas une consigne, c'est une pose

Toute la vivacité de la v5 repose sur une hypothèse : un tunnel vivant produit
des handshakes réguliers, donc l'âge du dernier handshake est un signal
exploitable. Sans keep-alive persistant, l'hypothèse tombe — un tunnel
authentiquement inactif ne handshake pas, son dernier remonte à des heures, et
les mécanismes de [§12.4](#124-récupération-dun-slot-sans-client) et de
[§12.5](#125-redémarrage-de-la-gateway) couperaient un client sain.

En faire une exigence documentée, laissée à la vigilance de l'opérateur, serait
une dépendance silencieuse : rien ne casse à la configuration, tout casse le
jour où quelque chose tombe. **La gateway pose donc elle-même le keep-alive**,
au lieu de compter sur celui du client.

| Emplacement | Rôle |
| --- | --- |
| pair gateway → client, 25 s | garantit les handshakes que la gateway observe |
| profil Orion → gateway, 25 s | traversée de NAT, inchangé depuis la v4 |

La différence est celle entre une propriété vérifiable et une propriété
espérée : la gateway ne peut pas inspecter la configuration d'un client, mais
elle contrôle entièrement la sienne. En émettant elle-même un paquet toutes les
25 secondes vers chaque pair négocié, elle provoque un rekey environ toutes les
deux minutes tant que le pair répond, et l'échec de ces rekeys est précisément
le signal de disparition qu'elle cherche. L'hypothèse devient une conséquence de
sa propre configuration.

Trois conséquences normatives :

1. `WgPeer` et `helios_wireguard::PeerConfig` portent un intervalle de
   keep-alive, absent en v4 où seul le profil Orion en avait un.
2. `helios_provisioning::admission` refuse d'écrire un pair négocié sans
   keep-alive, et applique 25 secondes par défaut. Un `0` explicite est un refus,
   pas une désactivation.
3. Le chargement de `network.toml` et sa relecture à chaud valident la même
   règle. Un fichier édité à la main pour désactiver le keep-alive d'un pair
   négocié fait échouer le démarrage en nommant le pair, plutôt que de dégrader
   la détection sans le dire.

Le coût est d'un paquet de trente-deux octets toutes les 25 secondes et par
pair, et de deux ou trois handshakes perdus vers un client déjà parti avant que
son slot soit récupéré.

### 12.2 Cycle de vie du PSK

Cette section gouverne le PSK frais du mode `ml_kem`. Le PSK de `static_psk`
reste une donnée de configuration des deux pairs : il n'expire pas, n'est pas
remplacé par une transaction fraîche et n'est pas retiré par `release`. Une
négociation statique vérifie l'engagement, pose la valeur configurée et prouve
le handshake, puis le commit place le slot dans l'état `configured_static`, sans
propriétaire transactionnel.

Le PSK `ml_kem` est conservé des deux côtés après le commit. Il est retiré dans
les cas suivants, et seulement ceux-là :

| Cause | Effet gateway | Effet Orion |
| --- | --- | --- |
| `release` signé reçu dans WireGuard ([§7.5](#75-libération-signée-dans-le-tunnel)) | slot vidé | PSK zéroïsé |
| remplacement atomique par une nouvelle négociation commitée | slot écrasé | PSK remplacé |
| révocation d'admission (`helios peer remove`) | pair retiré | — |
| vieillissement du handshake ([§12.4](#124-récupération-dun-slot-sans-client)) | slot vidé après 300 s | — |
| échéance de durée de vie ou plafond d'octets ([§12.3](#123-politique-de-renouvellement)) | slot vidé | PSK zéroïsé |
| redémarrage de `heliosd` ([§12.5](#125-redémarrage-de-la-gateway)) | tous les slots vidés | PSK conservé jusqu'à renégociation |

À l'échéance constatée par Orion, dans tout état du tunnel, Orion efface la
copie que tient son contrôleur et retire le PSK du pilote WireGuard : il
réinscrit le pair sous une clé aléatoire de 256 bits, que la gateway n'a pas,
tirée du générateur des secrets puis effacée. Le tunnel cesse de transporter du
trafic ; il ne continue jamais sans PSK. L'adaptateur et ses routes restent en
place. Orion n'écrit cette clé dans aucun de ses propres messages.

- Si la réinscription n'est pas confirmée, Orion le journalise et recommence à
  chaque sondage jusqu'au succès.
- Une clé posée depuis par une négociation ou un renouvellement n'est pas
  écrasée, sauf si le renouvellement qui l'a posée échoue avant sa
  confirmation.
- Aucun retour arrière ultérieur ne repose le PSK échu.
- Le retrait ne négocie rien : il ne dépend pas de la validité du certificat PQ
  épinglé, qui reste exigée pour se connecter et pour renouveler.

La renégociation de [§12.5](#125-redémarrage-de-la-gateway), sur le port
public, est ensuite tentée. Elle part d'elle-même si le tunnel était `up` ;
sinon le journal invite à se déconnecter puis à se reconnecter quand aucune
négociation n'est en cours. Le `release` d'une déconnexion, dans un tunnel qui
ne transporte plus rien, reste borné à deux secondes.

Sous Linux en tunnel complet, cette renégociation sort du tunnel : la socket
de négociation porte la marque de la socket WireGuard. Le nom de la gateway est
demandé au résolveur du système : quand la demande échoue, à travers un tunnel
mort par exemple, Orion reprend les dernières adresses qu'il connaît à ce nom.
Orion ne choisit aucun résolveur ; celui du système peut sortir hors du tunnel.

Une déconnexion VPN explicite en mode `ml_kem` déclenche un `release` sur l'API
interne **avant** la zéroïsation de sa copie locale du PSK, puis le démontage de
l'adaptateur. La tentative est faite dans le tunnel, bornée à deux secondes,
sans repli vers le port public, et son échec ne retarde jamais davantage la
déconnexion. La désinstallation d'un profil fait de même si le tunnel, le
reçu de commit et une identité utilisable sont encore disponibles : la
suppression déconnecte d'abord, puis retire, parce que le `release` voyage dans
ce tunnel et est signé par l'identité de ce profil. Si le démontage de
l'adaptateur échoue, la suppression est refusée : le profil reste associé à
l'adaptateur encore monté et permet de réessayer. En
`static_psk`, Orion démonte seulement son adaptateur et libère sa copie mémoire ;
la source configurée reste protégée dans son stockage.

Un changement de profil, ou la reconnexion d'un profil devenu `classic`,
commence par la même tentative pour le PSK `ml_kem` précédent, avant toute
négociation ou tout montage, à travers l'ancien tunnel encore monté. Orion
garde le reçu de ce PSK, séparé du reçu courant, jusqu'à la fin de la
tentative, qu'elle réussisse, échoue ou dépasse les deux secondes. Si une
nouvelle connexion ou une déconnexion annule la tentative, elle la reprend
avant de monter ou de démonter quoi que ce soit ; la gateway accepte sans effet
un `release` répété.

Pour un profil négocié que l'adaptateur ne capte pas encore, Orion pose avant
de négocier un pair sous une clé aléatoire que la gateway n'a pas : l'ancien PSK
quitte alors le pilote, et le trafic du nouveau profil est retenu. Un profil
`classic` pose directement son pair, qui remplace l'ancien. Pour un profil déjà
capté, reconnexion ou réparation du même profil aux mêmes préfixes, rien n'est
posé avant la négociation : l'ancien PSK reste sur le pilote jusqu'à la pose du
nouveau.

Au changement de profil, cette retenue remplace les adresses et les routes. Un
préfixe que seul l'ancien profil demandait est rendu dès cet instant et sort
par la table ordinaire du poste, avant même que la nouvelle connexion ait
réussi. Orion retire lui-même ce que le système garde : les routes IPv6 sous
Linux, les adresses et les routes sous Windows. Si un préfixe du nouveau profil
n'a pas pu être posé, les anciennes routes de sa famille restent captées par
l'interface.

Le nom de la gateway est résolu **avant** la retenue, ainsi que celui de
l'endpoint WireGuard s'il désigne un autre hôte : un nom irrésoluble est ainsi
refusé sans rien préparer. Tant que rien ne capte le trafic, à la première
connexion comme après la disparition de l'interface, ces requêtes DNS partent
par le réseau du poste, où le nom de la gateway est visible, et le trafic du
profil n'est pas encore retenu pendant leur durée.

Si la nouvelle connexion échoue, l'adaptateur est
retiré, et l'ancien PSK avec lui. Si ce retrait est refusé alors que rien n'a
été posé, Orion retire l'ancien PSK comme à l'échéance, sous une clé aléatoire,
sans toucher aux routes, et recommence tant que la réinscription n'est pas
confirmée. Dès qu'une pose a pu modifier le pilote, ou après une déconnexion
réussie, l'ancien pair n'est plus jamais réinscrit.

Une déconnexion dont le retrait de l'interface échoue n'en est pas une :
l'adaptateur reste tenu pour monté, et le PSK qu'il porte, celui du reçu rendu
ou d'un candidat suivi, est retiré aussitôt sous une clé aléatoire, sans
retirer d'interface ni de route. La réinscription est retentée tant qu'elle
n'est pas confirmée, jusqu'à la connexion ou la déconnexion suivante. Une
connexion qui n'a ensuite rien posé la reprend, candidat compris. L'ancien PSK
n'est jamais reposé.

Si l'absence de l'interface est établie (lien disparu sous Linux, socket de
contrôle disparue sous macOS), elle n'est plus tenue pour montée et la reprise
cesse. Sous Windows, où aucune lecture ne l'établit, la reprise se poursuit
jusqu'à la connexion ou la déconnexion suivante.

N'ont rien posé les échecs de la validation du profil, de ses adresses, de ses
clés, de l'accès au pilote ou de la création de l'interface. Dès la
configuration de l'interface, la pose peut être partielle.

Le candidat `ml_kem` d'une négociation qu'aucun reçu ne porte (première
connexion échouée, budget de [§12.5](#125-redémarrage-de-la-gateway) épuisé,
ancien reçu échu) a sa propre échéance, celle d'un PSK négocié, durée de vie ou
plafond de volume, comptée depuis sa pose. Orion ne le retire pas plus tôt : la
gateway a pu le valider. À l'échéance, il réinscrit le pair sous une clé
aléatoire, comme ci-dessus. Une nouvelle pose ou un commit met fin à ce suivi.
Un échec ultérieur qui n'a rien posé ne hâte pas cette échéance, sauf après
une déconnexion en échec, et ne réinscrit pas à sa place le pair d'un reçu plus
ancien. Un candidat
`static_psk` est la clé configurée par l'opérateur et n'est pas vieilli.

Un renouvellement qui échoue avant sa confirmation alors que l'ancien PSK est
arrivé à échéance ne le remet pas en place : Orion retire aussitôt le candidat,
que la gateway annule, sous une clé aléatoire. Si la remise en place de
l'ancien PSK est refusée avant cette échéance, le candidat reste jusqu'à elle.

Un reste est connu, où le pilote peut garder un PSK que rien ne vieillit : la
pose de la nouvelle connexion échoue pendant ou après la configuration de
l'interface, ou elle est annulée avant sa réponse, alors que le pilote n'a rien
modifié. Orion ne sait pas le distinguer d'une pose partielle et ne réinscrit
pas l'ancien pair.

Si une déconnexion `ml_kem` arrive pendant `preparing`, Orion annule la tâche
et ferme la connexion de transaction. La garde gateway rollbacke le candidat ;
aucun `release` n'est envoyé sans commit vérifié et sans tunnel établi. Si le
commit gagne la course mais que son reçu n'atteint pas l'état d'Orion, le slot
reste committé jusqu'à son remplacement ou à la récupération de §12.4. En
`static_psk`, la fermeture rollbacke le slot à son état précédent (`empty` ou
`configured_static`), réécrit le PSK statique au plan de données et aucun
`release` n'est envoyé.

Une seule forme de silence est interprétée : celle du **plan de données**. Le
vieillissement du handshake WireGuard dit qu'un pair ne communique plus, parce
que c'est exactement ce que WireGuard mesure et ce sur quoi il fonde déjà
l'expiration de ses propres sessions. Le silence d'une **connexion de
contrôle**, lui, n'est plus jamais interprété : le timeout QUIC n'existe plus et
ne doit être remplacé par aucun équivalent. La distinction est le fond de la v5
— la vivacité se lit là où passe le trafic, pas sur un canal parallèle dont la
chute ne prouve rien sur le tunnel.

Le remplacement est **atomique** : la gateway pose le nouveau PSK dans le slot,
et l'ancien n'existe plus qu'en mémoire de transaction, comme donnée de
restauration, jusqu'à la signature du commit. Il n'y a jamais deux PSK valides
simultanément pour un même pair.

Toutes les causes du tableau empruntent le sérialiseur de §11.1. « Atomique »
désigne donc aussi la concurrence avec l'échéance, la récupération, le
hot-reload et la révocation, pas seulement les deux écritures du renouvellement.

### 12.3 Politique de renouvellement

WireGuard renouvelle ses clés de session, mais le PSK `ml_kem` reste identique
aussi longtemps qu'il est posé. Un tunnel de longue durée finirait par protéger
des mois de trafic avec un unique secret ML-KEM. La v5 y met une borne.

| Paramètre | Valeur |
| --- | --- |
| durée de vie maximale d'un PSK `ml_kem` | 24 heures |
| plafond d'octets d'un PSK `ml_kem` | 100 Gio (`rx_bytes + tx_bytes` du pair), constante `aether`, **non signée** |
| renouvellement déclenché par Orion | à 80 % de la durée de vie (19 h 12) **ou** de 80 % du plafond (80 Gio), le premier atteint |
| fenêtre restante pour renouveler | 4 h 48 ou 20 Gio, incluses dans les limites |
| retrait ferme gateway | à 100 % de l'un ou l'autre, sans grâce supplémentaire |

Le seuil était de 90 % avant l'amendement du 2026-10-09. Le volume est le seul
compteur d'usure que les deux bouts savent lire : le compteur anti-rejeu de
WireGuard appartient aux clés de session, repart à zéro à chaque rekey de 120 s
et n'est exposé ni par le noyau ni par WireGuard-NT. Le plafond est une
constante partagée et non un champ signé : le signer changerait les octets
authentifiés de la réponse et ferait refuser la réponse d'une gateway à jour par
tout Orion déployé. Changer un jour cette valeur exigera de la signer, comme la
durée de vie. Aucune variable ni option ne raccourcit la durée de vie ou le
plafond dans un binaire livré.

La gateway enregistre au commit `rx_bytes + tx_bytes` du pair comme point de
départ et retire le slot committé à 100 % du temps ou du volume, dans la boucle
qui applique déjà les 24 heures. Si le compteur courant est inférieur au point
de départ (pair recréé), le point de départ prend la valeur courante. Aucun
retrait n'est décidé sur un candidat `preparing` à ces limites ; le plafond
strict ci-dessous dit quand un candidat non restauré est jugé. Le journal nomme
la cause : durée ou volume. Orion applique la même règle de point de départ ;
son âge est défini ci-dessous.

**Plafond strict (gateway Linux).** Le retrait reste demandé à 24 heures ou
100 Gio. Si le PSK `ml_kem` committé n'est pas confirmé retiré à 25 heures ou
120 Gio, la gateway coupe par le pare-feu tout trafic du tunnel de ce pair :
en entrée, en relais et en sortie, sur ses adresses IPv4 et IPv6, flux établis
compris. Les règles précèdent toute ouverture, n'en ajoutent aucune, ne
changent pas la politique par défaut et ne visent aucun autre pair. Le port
WireGuard et le port public de négociation restent ouverts au pair ; la
négociation dans le tunnel est coupée avec le reste. Avant ces deux seuils, un
pair n'est coupé que si un retrait dû pour l'âge ou le volume a été refusé et
que deux lectures consécutives de ses compteurs ont ensuite échoué : son volume
n'est plus borné par rien. Une lecture réussie remet ce compte à zéro. Un
retrait refusé pour silence ne compte pas. Un retrait refusé reste redemandé,
même si le compteur repart de zéro. Un slot `preparing` est jugé sur le PSK
committé qu'il conserve ; tant que sa restauration est refusée, ce retrait est
tenu pour refusé dès 24 heures ou 100 Gio.

S'il n'en conserve aucun, un candidat `ml_kem` dont la pose a été entreprise et
dont la restauration est refusée est jugé à sa place, aux mêmes seuils et par
la même coupure : il peut porter du trafic avant tout commit. Son âge se compte
depuis la pose, son volume depuis le premier relevé qui suit le refus. Le
retrait dû est ici la restauration : elle est tenue pour refusée dès 24 heures
ou 100 Gio. Un candidat `static_psk`, une pose non entreprise et une
préparation en cours sans restauration refusée ne sont pas jugés.

La coupure cesse quand le retrait est accepté, au commit d'un nouveau PSK ou au
retrait du pair. Un candidat non committé et un rollback qui restaure l'ancien
la conservent, comme une horloge reculée ou un compteur reparti de zéro. Pour
un candidat jugé, elle cesse quand la restauration est acceptée ou au retrait
du pair ; son propre commit ne la lève pas : le PSK committé garde l'âge, le
volume compté et la coupure.
`GET /api/status` porte alors `psk_blocked: true` et `post_quantum: false` pour
ce pair, seulement une fois les règles acceptées par le pare-feu.

Limites. Le plafond est tenu par `heliosd`, non par le noyau :

- il est constaté par relevé toutes les dix secondes : la coupure peut suivre le
  seuil de deux périodes, et le volume le dépasser du trafic correspondant ;
- rien ne coupe un pair tant que `heliosd` est arrêté ou bloqué ;
- si le pare-feu refuse aussi les règles, la gateway journalise une erreur, le
  signale à la console, ne déclare pas le pair bloqué et réessaie ; aucun autre
  pair n'est coupé ;
- un compteur qui repart de zéro avant 120 Gio fait repartir le volume compté,
  sauf retrait déjà refusé, alors redemandé ;
- si les compteurs ne se lisent pas sans qu'aucun retrait dû ait été refusé, le
  volume n'est pas jugé : seul l'âge borne le PSK ;
- la coupure n'est pas persistée. Un arrêt la maintient dans les règles
  laissées en place ; un démarrage les remplace, avant la remontée de
  l'interface. Si cette remontée échoue alors que l'ancienne interface subsiste,
  ses flux établis repassent ;
- pare-feu désactivé pour maintenance : aucune coupure, et aucune n'est
  annoncée.

La gateway mesure les 24 heures depuis la pose du candidat avec une source de
temps écoulé monotone qui inclut la suspension du système (`CLOCK_BOOTTIME`
sous Linux). Cet âge est combiné à l'âge mural et l'échéance la plus précoce des
deux est retenue, y compris quand la plateforme fournit la primitive : une pause
d'hyperviseur peut n'être comptée par aucune horloge monotone. Un recul de
l'horloge murale ne prolonge donc jamais un slot. En contrepartie, un saut avant
d'au moins 24 heures de cette horloge retire le PSK, même d'un pair présent.
Sans la primitive, le temps monotone et le temps mural sont combinés de même.
Orion mesure depuis sa propre pose et retient, à 80 % comme à 100 %, l'âge le
plus long que donnent le temps monotone (`Instant`), l'horloge murale et, sur
les plateformes suivantes, une source qui inclut la veille : `CLOCK_BOOTTIME`
sous Linux, `GetTickCount64` sous Windows. Un recul de l'horloge murale pendant
ou après une veille n'y prolonge donc pas un PSK. Aucune autre plateforme n'est
une cible d'Orion : aucune source n'y est lue. Sans lecture, à la pose ou
ensuite, les horloges monotone et murale décident seules, et l'absence est
journalisée une fois : la veille n'est alors comptée que par l'horloge murale,
sauf si `Instant` la compte. Une pause d'hyperviseur que ni ces sources ni
l'horloge murale ne voient n'est pas comptée. Le comportement après une veille
réelle reste à valider sur les systèmes cibles.
`psk_lifetime_secs = 86400`, signé dans la réponse `ml_kem`, interdit aux deux
bouts de diverger silencieusement sur la politique.

Orion renégocie également sur événement :

- reconnexion utilisateur ;
- activation (`activation_at`) d'une identité cliente renouvelée, après que
  la promotion échue a été appliquée, comme avant toute négociation
  ([ROTATION-CERTIFICATS](ROTATION-CERTIFICATS.md)) ; en cas d'échec, le
  renouvellement suit le calendrier des autres (1, 2, 4, 8 puis 15 minutes) et
  le même chemin (port public sur lien étroit, §7.6) ;
- échéance de 80 % sur un tunnel dont la MTU ne porte pas QUIC (§7.6).

Un changement de réseau ou un incident côté gateway se manifeste par le
vieillissement du handshake ci-dessous
([§12.5](#125-redémarrage-de-la-gateway)).

Orion renégocie enfin sur **vieillissement du handshake** : si le backend ne
rapporte plus de handshake réussi depuis 150 secondes alors que le tunnel est
censé être monté, Orion relance une négociation complète au lieu d'attendre. Ce
déclencheur remplace ce que la chute du lien QUIC signalait en v4 ; il est
détaillé en [§12.5](#125-redémarrage-de-la-gateway).

Chaque renouvellement est une **transaction complète** : nouveau challenge,
nouveaux nonces, nouveau `transaction_id`, nouveau matériel ML-KEM. Rien n'est
réutilisé d'une négociation précédente. Le renouvellement automatique se
négocie dans le tunnel ([§7.6](#76-renouvellement-dans-le-tunnel)) ; aucun PSK
n'est négocié à l'avance, puisqu'un PSK négocié est posé sur le plan de données
avant d'être annoncé et que le commit exige la preuve d'un handshake avec lui.

Après un rollback ou un délai dépassé, Orion retente dans le tunnel après 1, 2,
4, 8 puis 15 minutes, délai plafonné à 15 minutes, jusqu'à 100 % de la limite.
Au-delà, la gateway retire le slot et le chemin existant (vieillissement du
handshake, puis négociation publique) reprend. Orion propose aussi une action
manuelle « Renouveler la clé post-quantique », refusée hors d'un tunnel monté en
`ml_kem` et désactivée tant qu'un renouvellement est en cours, de son départ à
son issue ; c'est elle qui permet de mesurer le critère ci-dessous sur le code de
production.

#### Ce qu'un renouvellement fait au plan de données

Un renouvellement se déroule tunnel monté, et c'est le cas le plus délicat du
protocole. Il faut être exact sur le comportement de WireGuard : le PSK entre
dans **chaque** handshake, pas seulement le premier. Les clés de transport déjà
dérivées, elles, ne dépendent plus de lui. Deux conséquences en découlent, et la
seconde impose une règle que la simple pose du nouveau slot ne suffit pas à
satisfaire.

**Première conséquence — la fenêtre de désaccord.** La gateway pose le nouveau
PSK à l'étape 6, avant d'envoyer la réponse ; Orion pose le sien à l'étape 7,
dès qu'il l'a dérivé. Entre les deux, les PSK diffèrent et tout handshake
échoue. Cette fenêtre vaut un aller-retour réseau plus une décapsulation
ML-KEM — quelques dizaines de millisecondes — et elle est **irréductible** :
Orion ne peut pas poser avant la réponse, puisque c'est elle qui porte le
ciphertext dont il dérive le PSK. Inverser l'ordre est impossible, pas
seulement indésirable. La session de transport en cours n'est pas affectée, et
un handshake malchanceux tombé dans la fenêtre est réémis par WireGuard cinq
secondes plus tard, bien avant les 180 secondes au bout desquelles il
abandonnerait la session.

**Seconde conséquence — le handshake ne vient pas tout seul.** Les preuves
exigées à l'étape 8 sont des observations **plus récentes que la pose du slot**
sur les deux backends. Sur une
première connexion, l'adaptateur monte et handshake immédiatement. Sur un
renouvellement, il n'y a aucune raison qu'un handshake survienne : la session en
cours est valide, WireGuard ne rekeye qu'après 120 secondes d'usage, et changer
la configuration d'un pair ne réinitialise pas sa session. Orion attendrait donc
sa preuve jusqu'à l'expiration du délai de confirmation, la gateway
rollbackerait, et **tout renouvellement échouerait** sauf à tomber par hasard
juste avant un rekey.

La règle est donc explicite : **lors d'un renouvellement, Orion force un
handshake immédiatement après avoir posé le nouveau PSK**, en réinitialisant la
session WireGuard du pair — retrait puis réinscription du pair avec le nouveau
slot — plutôt qu'en se contentant de mettre à jour le PSK. Orion n'envoie la
confirmation qu'après son observation ; Helios ne commit qu'après sa propre
observation. C'est ce qui rend l'étape 8 satisfaisable, et c'est la seule
différence de procédure entre une première connexion et un renouvellement.

**Le coût est une micro-coupure, et il faut la nommer.** Réinitialiser la
session détruit les clés de transport en cours : le trafic nouveau est
interrompu le temps d'un handshake WireGuard, typiquement moins d'une seconde
sur un chemin sain, et les paquets déjà en vol sont perdus comme ils le
seraient sur un rekey manqué. Une session TCP survit, une session temps réel
hoquette. Le renouvellement étant déclenché à 80 % de la durée de vie, cela représente
au moins une interruption par jour et par tunnel, à un instant qu'Orion choisit
et peut donc décaler ; un tunnel qui écoule 80 Gio plus vite en subit davantage
(à 1 Gbit/s soutenu, environ une toutes les 11 minutes).

Si le nouveau PSK ne produit pas de handshake sur **l'un ou l'autre** backend
dans le délai de confirmation, le
rollback de [§11.3](#113-causes-de-rollback) restaure le PSK précédent côté
gateway et Orion restaure le sien. Le tunnel se rétablit sur l'ancien secret, au
prix de la même micro-coupure ; le renouvellement est retenté.

**Confirmation en échec après la preuve.** La restauration de l'ancien PSK côté
Orion ne vaut qu'avant la preuve : elle est désarmée dès qu'Orion a observé le
handshake, avant d'envoyer la confirmation. Si la confirmation échoue ensuite,
Orion garde le nouveau PSK et planifie un nouveau renouvellement. Deux issues
sont possibles, et le texte ne présente pas la première comme la seule :

- la gateway a commité ([§11.5](#115-perte-du-commit--divergence-tolérée)) : les
  deux PSK sont identiques, le tunnel fonctionne et la renégociation suivante
  remet les deux verdicts en phase ;
- la gateway a restauré son PSK précédent ([§11.3](#113-causes-de-rollback)) :
  les deux PSK divergent jusqu'à ce que le handshake vieillisse, puis la
  renégociation du [§12.5](#125-redémarrage-de-la-gateway) rétablit le tunnel.

**Garde de rollback côté Orion.** Si la réinscription du pair échoue, Orion
réinscrit le pair avec l'**ancien** PSK. Cette restauration est portée par une
garde qui survit à l'annulation de la tâche : un retour asynchrone ordinaire ne
suffit pas, pour la même raison que la garde de la gateway. Si la restauration
échoue aussi, l'erreur est affichée et le chemin de reconnexion existant
s'applique. Après le commit, l'ancien PSK est effacé ; le nouveau n'est jamais
persisté.

#### Critère d'acceptation, et que faire s'il n'est pas tenu

Tout ce qui précède est un raisonnement sur le comportement de WireGuard, pas
une mesure. Il reste **conditionnel** : la mesure est l'essai V1 décrit au
[§20.2](#202-ce-qui-exige-les-machines-cibles) et dans
[TESTING](../testing/TESTING.md), renouvellement à chaud, sur cible, avec trafic
actif. Par décision du 2026-10-09 elle ne bloque plus l'écriture du code
([§20.0](#200-essais-bloquants)) : elle se mène sur le code de production, via
l'action manuelle, et rien n'est mesuré à ce jour.

Le critère est explicite. Sur un chemin sain :

| Mesure | Seuil |
| --- | --- |
| handshake observé après la réinitialisation de session | < 5 secondes |
| interruption du trafic applicatif | < 1 seconde |
| sessions TCP traversant le tunnel | aucune rompue |
| renouvellements consécutifs réussis | 20 sur 20 |

Le délai de confirmation de 45 secondes laisse en principe une marge large :
WireGuard réémet un handshake toutes les 5 secondes, soit environ neuf
tentatives dans la fenêtre. C'est ce qui rend l'échec peu probable — pas ce qui
le rend impossible sur un chemin dégradé, à forte perte ou à latence élevée.

Si le critère n'est pas tenu, **la politique de renouvellement est rouverte**,
et non corrigée en silence. L'issue de repli pré-arbitrée est unique : renoncer
au renouvellement en place et effectuer une renégociation complète sur le
port public, planifiée par Orion au même seuil de 80 %, l'adaptateur restant
monté : une déconnexion démonterait l'adaptateur et ouvrirait une fenêtre hors
tunnel. La coupure
devient franche et assumée de quelques secondes. Supprimer la preuve n'est pas
une issue admise : cela réintroduirait le commit sur la seule affirmation du
client et permettrait à une identité TLS/ML-DSA volée de remplacer le slot sans
détenir la clé privée WireGuard.

À 24 heures depuis la pose, ou à 100 Gio, la gateway vide le slot. Le tunnel meurt au
rekey WireGuard suivant, et Orion s'en aperçoit par le vieillissement du
handshake. Le journal nomme l'échéance ; c'est le seul retrait de PSK que le
client ne demande pas.

#### Ce que l'échéance ne survit pas

L'âge d'un PSK n'est **pas persisté** : il vit dans l'état runtime de la
gateway, comme le PSK lui-même. Un redémarrage de `heliosd` ne prolonge pas
l'échéance pour autant — il fait strictement plus sévère qu'elle, en vidant tous
les slots négociés ([§12.5](#125-redémarrage-de-la-gateway)).

### 12.4 Récupération d'un slot sans client

La disparition brutale d'un client — poste éteint, réseau coupé, processus tué —
n'envoie aucun `release`. En v4, la chute du lien QUIC la signalait en 35
secondes. Cette détection a disparu avec le lien, et laisser le slot posé
24 heures serait un recul disproportionné.

La v5 la reconstruit **sur le plan de données**, qui est désormais la seule
source de vivacité :

| Paramètre | Valeur |
| --- | --- |
| âge de handshake au-delà duquel un pair est réputé absent | 300 secondes |
| période d'observation | 10 secondes |

La gateway observe déjà l'âge du dernier handshake de chaque pair pour établir
l'état du tunnel. Le même observateur récupère le slot : un pair dont aucun
handshake n'a réussi depuis cinq minutes voit son PSK `ml_kem` retiré et
zéroïsé, et l'événement est journalisé en nommant le pair et l'âge constaté.

Ce silence se compte au plus tôt depuis le commit du slot. La confirmation a
prouvé un handshake frais avec ce PSK, alors que l'instantané observé, vieux
de dix secondes au plus, peut encore porter le handshake d'une session
précédente. Sans cette borne, un pair qui revient après une heure d'absence et
renouvelle dans la foulée voyait son slot retiré quelques secondes après le
commit : la gateway perdait le PSK que le client venait d'installer, le tunnel
tombait, et le renouvellement suivant était refusé faute de slot `ml_kem`
validé.

L'âge d'un handshake est daté par l'horloge murale, qui peut sauter. Pour juger
le silence, la gateway retient donc le minimum de cet âge et du temps monotone
écoulé depuis le dernier changement de la valeur observée, relevée dès le
commit : un saut de l'horloge, dans un sens ou dans l'autre, ne fabrique aucun
silence. La récupération peut en être retardée, jamais avancée : d'environ deux
périodes d'observation en temps normal ; après une mise en veille, pendant
laquelle le temps monotone ne court pas, le retrait demande au plus 300 secondes
de marche, à ces périodes près ; après un recul de l'horloge murale, il attend
qu'elle ait rattrapé ce recul, la durée de vie restant la borne. La durée de vie
de 24 heures, elle, garde l'échéance la plus précoce des deux horloges
([§12.3](#123-politique-de-renouvellement)) : un saut avant d'au moins 24 heures
retire le PSK même d'un pair présent.

Cinq minutes n'est pas une valeur ronde choisie au hasard. WireGuard abandonne
lui-même une session au bout de 180 secondes sans handshake : à 300 secondes,
la gateway ne détruit jamais quelque chose qui fonctionnait encore. Elle
constate ce que le plan de données a déjà acté.

Cette récupération suppose un keep-alive persistant. Cette hypothèse n'est pas
laissée au hasard : la gateway pose elle-même le keep-alive sur chaque pair
négocié, l'admission refuse d'en écrire un sans, et le chargement de la
configuration valide la règle
([§12.1](#le-keep-alive-nest-pas-une-consigne-cest-une-pose)). Un pair
négocié sans keep-alive ne peut donc pas exister par un chemin supporté, et un
`network.toml` édité à la main pour en créer un fait échouer le démarrage.

Le seuil de 300 secondes se lit à côté d'une valeur qui existe déjà :
`HANDSHAKE_STALE_AFTER_SECS`, fixée à 150 secondes, au-delà de laquelle la
gateway considère qu'un handshake ne prouve plus rien — c'est elle qui décide de
l'état du tunnel et donc du kill-switch. Le protocole n'introduit pas un seuil
concurrent : il en ajoute un **second, plus long**, pour une question
différente. À 150 secondes la gateway cesse de compter le pair comme connecté ;
à 300 secondes elle détruit son secret. Une ressource ne se libère pas au même
instant où l'on cesse de croire à une présence.

Ces 150 secondes se comptent avec l'horloge qui inclut la veille : un saut
avant de l'horloge murale ne périme pas un handshake que la gateway a vu
changer ; pour une valeur seulement trouvée, l'horloge murale compte aussi. Un
handshake daté après l'horloge murale, ou une horloge incluant la veille
illisible, ne prouve aucune présence.

Limite : un handshake dont l'horodatage recule (horloge murale reculée entre
deux handshakes) est bien vu comme un changement, mais son âge, à la lecture
qui voit ce changement, se lit à l'horloge murale seule. Un saut avant de cette
horloge avant cette lecture peut le faire juger périmé à tort, côté fermé,
jusqu'au handshake suivant.

Côté Orion, un handshake daté d'au plus 150 secondes après l'horloge murale
est tenu pour frais, en tolérance à un recul de cette horloge ; au-delà, il ne
prouve aucune présence. Pour juger la fraîcheur, la gateway, elle, n'accorde
aucune tolérance.

#### Ce qui reste en deçà de la v4

À 300 secondes contre 35, la fenêtre pendant laquelle un slot survit à son
client est huit fois plus longue. Il faut dire ce qu'elle vaut réellement.

Ce qu'elle ne change pas : le PSK reste inutilisable sans la clé privée
WireGuard du pair, qui n'a pas fui. Un slot posé pour un pair absent n'autorise
personne d'autre ; il occupe une entrée de la table des pairs, ce que fait déjà
toute admission.

Ce qu'elle change : un attaquant qui volerait la clé privée WireGuard du poste
**et** aurait enregistré la négociation dispose de cinq minutes au lieu de
trente-cinq secondes. Un tel attaquant, s'il détient aussi l'identité de
négociation, peut de toute façon renégocier lui-même quand il veut ; le gain de
la fenêtre courte était donc étroit, et il se payait par une architecture où
toute coupure WAN de 35 secondes tuait un tunnel sain. Cinq minutes est le point
où la détection reste utile sans qu'une perte de réseau ordinaire soit traitée
comme une disparition.

Le remède opérationnel d'un poste perdu n'est ni la fenêtre ni l'échéance :
c'est `helios peer remove`, qui coupe au handshake suivant.

### 12.5 Redémarrage de la gateway

Un PSK négocié n'est jamais persisté. Un redémarrage de `heliosd` relit
`network.toml`, qui n'en contient aucun, et resynchronise la table des pairs :
**tous les slots négociés sont donc vidés au démarrage**. Le mécanisme
d'adoption des secrets runtime ne couvre que le rechargement à chaud, où un état
en mémoire existe encore. Un pair de plancher `ml_kem` est alors posé sous une
clé aléatoire (§11.1) : entre le redémarrage et sa négociation suivante, un
voleur de sa clé WireGuard n'obtient aucun tunnel.

C'est le comportement voulu — un PSK survivant à un redémarrage sans que le
client le sache serait pire — mais il crée une situation que la v4 signalait et
que la v5 doit traiter autrement.

Après le redémarrage, chaque client :

1. conserve un PSK que la gateway n'a plus ;
2. continue de fonctionner sur ses clés de transport en cours ;
3. échoue silencieusement à son rekey suivant, jusqu'à deux minutes plus tard ;
4. n'a **aucun** canal qui le lui dise, le lien QUIC n'existant plus.

Sans traitement, l'utilisateur observerait un tunnel affiché comme monté qui
cesse simplement de porter du trafic, avec deux minutes entre la cause et le
symptôme. C'est exactement le mode de panne que l'invariant des keep-alives de
la v4 existait pour éviter.

Le traitement est le déclencheur de renégociation par vieillissement du
handshake, côté client, introduit en
[§12.3](#123-politique-de-renouvellement) : si Orion ne voit plus de handshake
réussi depuis 150 secondes alors que le tunnel est censé être monté, il
renégocie de lui-même. Le seuil est plus court que celui de la gateway parce que
les deux répondent à des questions différentes : la gateway se demande si elle
peut récupérer une ressource, Orion se demande s'il doit réparer son tunnel. Un
redémarrage de gateway est donc réparé en moins de trois minutes, sans geste de
l'utilisateur, et le journal client nomme la cause — handshake vieilli, pas
échec de négociation.

Cette renégociation reste **bornée** : trois tentatives, puis le tunnel passe
en erreur avec un message qui invite à se reconnecter. Une gateway durablement
absente ne doit pas produire une boucle de négociation agressive ; c'est la
même réserve que la v4 opposait à la reconnexion automatique. L'espacement
n'est pas celui de deux secondes que cette section nommait à l'origine : chaque
tentative est elle-même la boucle bornée de la négociation, dont le délai entre
essais est de onze secondes parce que [§4.5](#45-délais-et-limites) arme dix
secondes de repos après un rollback — une reprise à l'intérieur de cette
fenêtre est refusée par construction. Le budget n'est rendu que par un
handshake vu sur un tunnel `up` sans négociation en cours, jamais par le fait
d'avoir tenté une réparation ni par le handshake qu'un candidat obtient avant
son commit.

Le déclencheur attend aussi qu'aucune négociation ne soit en cours : la pose
d'un renouvellement efface le handshake précédent, et ce silence n'est pas un
slot perdu. La remise en place d'un ancien PSK compte comme négociation jusqu'à
un handshake, pendant quinze secondes au plus.

Le déclencheur exige un **reçu de commit `ml_kem`**. Un slot `static_psk` est
la configuration de l'opérateur : `network.toml` le contient, la gateway le
relit à chaque démarrage, donc il est toujours là et un handshake vieilli y
signifie autre chose. Un tunnel `classic` n'a pas de slot du tout et WireGuard
réessaie seul.

Le reçu précédent reste détenu jusqu'au commit de son remplaçant. Une
renégociation qui échoue avant ce commit ne prouve pas que l'ancien slot a
disparu : une déconnexion peut encore nommer exactement cette transaction dans
son `release` signé. Orion ne repasse à `Up` sur ce reçu que si son handshake
revient, que son commit a été vérifié **et** que le pilote porte encore son
PSK : aucune pose n'a été tentée par-dessus, ou la remise en place de l'ancien
PSK a réussi.

Sinon, le reçu ne prouve rien : un candidat est resté sur le pilote, ou la
confirmation de ce PSK est restée sans réponse vérifiée, par le port public
comme dans le tunnel. La gateway a pu annuler ce PSK ou le valider. Depuis
l'erreur, avec ou sans handshake, et dès qu'aucune négociation n'est en cours,
Orion renégocie alors de lui-même, comme le prévoit
[§11.5](#115-perte-du-commit--divergence-tolérée) ; `Up` reste réservé au commit
vérifié. Ces essais sont comptés dans le même budget de trois. Le reçu sert
encore à la libération et à l'échéance.

Depuis l'erreur, les essais sont espacés, pour qu'une coupure de quelques
minutes n'épuise pas le budget en quelques secondes. Le premier part aussitôt.
Le suivant attend une minute s'il est le deuxième, deux minutes s'il est le
troisième, à compter du premier sondage qui constate l'échec du précédent. Le
journal annonce le dernier essai ; son échec est suivi d'un message qui invite
à se reconnecter. Une connexion demandée par l'utilisateur efface l'attente.

Une réparation ne s'exécute jamais en même temps qu'une connexion ou une
déconnexion demandée par l'utilisateur : le geste l'emporte et l'annule.

Un tunnel `up` dont l'interface disparaît est remonté par la même renégociation,
qui remet d'abord l'adaptateur et bloque le trafic. Il en va de même d'une
disparition constatée depuis l'erreur quand un reçu est gardé ; sans reçu, rien
n'est tenté. Un échec est réessayé, avec un
reçu vérifié ou échu, sous le même budget et le même espacement ; si l'adaptateur
lui-même est refusé, l'écran dit le poste exposé. Une connexion ou une déconnexion
demandée par l'utilisateur met fin à ces essais. La disparition n'est
découverte que sous Linux : sous Windows elle ne l'est pas, et l'écran peut
continuer d'afficher « Protégé » alors que le trafic sort hors du tunnel.

Restent à la main, par une reconnexion : une erreur après que le budget est
épuisé ; une erreur sans reçu, dont la première connexion ; un lien de session
perdu ; et, hors d'une interface disparue, un reçu échu ou un échec qui n'a
rien posé avec un reçu vérifié, si son handshake ne revient pas. Aucun de ces
cas ne déclenche de reconnexion automatique depuis l'erreur.

## 13. Déroulement nominal

```mermaid
sequenceDiagram
    participant O as Orion
    participant Q as QUIC + mTLS
    participant H as heliosd
    participant D as plan de données

    O->>Q: ClientHello QUIC
    Q-->>O: Retry si l'adresse n'est pas validée
    O->>Q: transport TLS 1.3 mutuel
    O->>H: challenge_request
    H-->>O: challenge 32 octets + identité gateway
    O->>H: requête v5 + certificat PQ + signature
    H->>H: challenge consommé, pair, gateway visée, plancher
    H->>H: fraîcheur, certificat PQ, signature
    H->>H: préparer le slot et le ciphertext éventuel
    H->>D: installer le slot candidat
    D-->>H: installation acceptée
    H-->>O: réponse + certificat PQ + signature
    O->>O: vérifier la réponse, borner le délai, dériver le même PSK
    O->>D: poser le slot côté client
    O->>D: attendre une nouvelle observation de handshake
    O->>H: confirmation signée
    D-->>H: nouvelle observation du même handshake
    H->>H: élever et persister le plancher
    H->>H: signer le commit — point de non-retour
    H-->>O: commit signé
    O->>O: vérifier le commit
    O->>Q: fermeture explicite de la connexion
    O->>O: TunnelState::Up
```

### Étape 1 — préparation côté Orion

Orion charge le profil, vérifie que `mode >= minimum_mode`, charge l'identité
protégée, résout l'endpoint, puis ouvre un socket UDP épinglé à l'interface de
négociation. Le socket est préparé **avant** la montée de l'interface WireGuard,
pour éviter une migration QUIC vers la route capturée par le tunnel.

La génération de `transaction_id`, `client_nonce` et de la paire ML-KEM
intervient seulement après réception du challenge : la requête ne peut de toute
façon pas être signée avant.

### Étape 2 — filtrage QUIC

La gateway applique les limites dans cet ordre :

1. Retry QUIC pour valider l'adresse source ;
2. limite de 32 handshakes par IPv4 ou préfixe IPv6 `/64` et par minute ;
3. limite de 32 négociations simultanées par IPv4 ou préfixe IPv6 `/64` ;
4. limite globale de 128 négociations simultanées ;
5. TLS 1.3 mutuel sans reprise ni 0-RTT, ALPN dédié ;
6. résolution de l'empreinte TLS vers son unique pair admis, puis limite par
   identité ;
7. un seul flux bidirectionnel, aucun flux unidirectionnel, fenêtres bornées ;
8. durée absolue de 90 secondes.

Une adresse source falsifiée n'atteint donc jamais TLS.

### Étape 3 — challenge

Orion envoie son unique `challenge_request`. Helios a déjà lié la connexion au
pair trouvé par l'empreinte TLS ; il produit 32 octets, les attache avec cette
identité à l'état de la connexion et répond en nommant son identité : clé
publique WireGuard et `server_name`. Cette réponse n'engage rien — elle ne coûte
ni signature, ni allocation durable.

Orion vérifie que l'identité annoncée correspond à ce que son profil épingle. Un
écart est un échec local immédiat, journalisé en nommant les deux valeurs.

### Étape 4 — validation de la requête

Le code gateway effectue ces contrôles, dans cet ordre :

1. challenge présent dans l'état de la connexion, non expiré, non consommé, égal
   à celui que porte la demande, puis **consommation atomique** : le challenge
   est consommé à ce contrôle, avant tous les suivants ;
2. version, représentations canoniques, formes, dont les longueurs, matériaux de
   mode et exclusivité ;
3. `client_wg_public_key` égale à celle du pair déjà lié par l'empreinte TLS ;
4. `gateway_wg_public_key`, `server_name` et `gateway_certificate_fingerprint`
   égaux à l'identité effectivement servie ; l'admission de l'empreinte TLS et
   la clé du contrôle 3 sont ensuite relues ;
5. vérification du plancher du pair ;
6. fraîcheur de l'horodatage avec `abs_diff` ou calcul vérifié, avant toute
   cryptographie sur la demande — aucune soustraction susceptible de déborder ;
7. empreinte du certificat PQ admise pour le pair ;
8. certificat PQ client signé par `CA-PQ`, avec les contrôles d'entrée
   FIPS 204 ;
9. signature ML-DSA-87 de la requête, avec les contrôles d'entrée FIPS 204 ;
10. identifiant absent du cache de défense en profondeur ;
11. absence de transaction concurrente et de période de repos pour ce pair ;
12. par le tunnel, seul un slot `ml_kem` committé est renouvelable, par une
    demande `ml_kem` ([§7.6](#76-renouvellement-dans-le-tunnel)) ;
13. réservation de la génération, sous le sérialiseur du pair ;
14. en `ml_kem`, contrôle d'entrée FIPS 203 de la clé d'encapsulation
    (vérification du module), fait par l'encapsulation de
    l'[étape 5](#étape-5--préparation-du-matériau) ;
15. en `static_psk`, PSK configuré présent et engagement égal, comparé en temps
    constant ([étape 5](#étape-5--préparation-du-matériau)).

Les contrôles 10 à 13 se font sous ce sérialiseur, où l'admission et le plancher
sont aussi relus avant la réservation.

Aucun effet durable ne précède la réussite du dernier contrôle : rien n'est
écrit sur disque, aucun plancher n'est relevé et aucun candidat n'est posé au
plan de données. Les contrôles 14 et 15 échouent après la réservation : la
gateway abandonne alors la transaction. Elle réécrit au plan de données le PSK
que le pair portait à la réservation, rend au slot son état antérieur et n'arme
aucun repos, aucune pose n'ayant été tentée. Il reste, en mémoire seulement,
l'identifiant dans le cache anti-rejeu et deux générations consommées, l'une par
la réservation, l'autre par l'abandon ; la réponse n'en dit rien au pair. Si la
réécriture échoue, la sortie de la connexion la redemande une fois ; si elle
échoue encore, le slot reste `preparing` et le pair réservé, fermé par défaut
([§11.1](#111-états-gateway), [§11.3](#113-causes-de-rollback)). Les autres
échecs qui suivent la réservation et précèdent la pose sont abandonnés de la
même façon.

Le challenge n'a que la connexion pour porteur : sa consommation est locale à
la connexion et ne passe pas par le sérialiseur du pair, sous lequel se fait la
réservation de la génération. Ce sérialiseur couvre au moins la clé publique
WireGuard du pair authentifié par TLS ; cette clé n'est jamais une valeur
choisie avant authentification.

Tout échec d'une demande décodée produit un unique `rejected` (`internal` si la
génération du pair est épuisée ou si la pose échoue ; une pose annulée avant
d'atteindre le plan de données, l'admission du pair ayant été retirée
entre-temps, répond `rejected`, [§11.1](#111-états-gateway)), puis ferme la
connexion et détruit le challenge ; une trame indécodable ne reçoit aucune
réponse ([§5.3](#53-erreurs-publiques)). Un client légitime rouvre une connexion
et obtient une autorisation fraîche ; un client hostile ne peut pas transformer
un challenge en oracle cryptographique réutilisable.

Deux autres fermetures peuvent n'envoyer aucune trame. L'échéance absolue de la
connexion (90 secondes, [§4.5](#45-délais-et-limites)), atteinte avant la
lecture de la demande ou pendant son traitement, peut fermer sans répondre ; une
transaction non committée est alors abandonnée. L'idle timeout QUIC (50
secondes) ferme au niveau transport la connexion d'un client resté silencieux :
un challenge présenté après cette fermeture n'est jamais lu et ne reçoit pas de
`rejected`. Un challenge expiré dont la demande est lue sur une connexion encore
ouverte reçoit, lui, `rejected`.

### Étape 5 — préparation du matériau

| Mode | Opération gateway |
| --- | --- |
| `static_psk` | retrouver le PSK dont l'engagement correspond, en temps constant |
| `ml_kem` | valider la clé selon FIPS 203, encapsuler, dériver et préparer le ciphertext |

Le slot précédent est conservé en mémoire dans la transaction, jusqu'à la
signature du commit.

### Étape 6 — pose gateway

Helios envoie une `InstallPskRequest` au contrôleur du plan de données. La pose
modifie la configuration runtime en mémoire, le pair WireGuard du backend et le
slot PSK du noyau.

Une fois la pose acquittée, sous le verrou du slot et avant de répondre, Helios
mémorise dans l'état `preparing` la valeur brute du dernier handshake rapportée
par le backend : c'est la référence de la preuve
([§11.2](#112-ordre-des-opérations-au-commit)). Si cette lecture échoue, la pose
est défaite.

La réponse de préparation ne part qu'après l'acquittement du plan de données et
la lecture de la référence.
Une erreur de pose refuse la négociation avec `internal` et ne produit aucune
réponse de succès.

### Étape 7 — réponse et pose Orion

Orion vérifie la version, la transaction, le challenge, le mode, la clé
WireGuard gateway, la chaîne du certificat PQ gateway sous une ancre `CA-PQ` en
vigueur à l'instant (l'ancre épinglée ou, pendant un chevauchement, l'ancre
suivante authentifiée par la transition signée de la
[rotation](ROTATION-CERTIFICATS.md#92-état-et-émission), sans autre ancre),
l'autorisation de son empreinte dans l'état actif/suivant du profil et la
signature ML-DSA-87 gateway. La feuille PQ de la réponse doit être celle que la
requête a visée, et appartenir, avec la feuille TLS présentée par la connexion,
à une même paire autorisée. Orion vise la paire dont il a observé la feuille
TLS ; si les deux paires partagent cette feuille, il vise d'abord la dernière
acceptée puis l'autre, sur `rejected`, sans attendre. Quand aucune paire n'a
encore été acceptée par le processus — au premier essai, et après tout
redémarrage qui efface cette mémoire —, il vise d'abord la paire suivante, puis
l'autre sur `rejected`. Cet ordre d'essai n'élargit aucune confiance : chaque
cible reste vérifiée contre la feuille TLS de la connexion, la paire autorisée
et l'ancre en vigueur. Au pire, il coûte une requête refusée de plus par essai.
Une séquence compte trois essais au plus, séparés de 11 secondes, donc six requêtes
au plus. Ce n'est pas un débit : les connexions perdantes de la course entre
adresses comptent aussi dans les quotas, et une nouvelle séquence peut commencer
dans la même minute. Orion ne promet donc aucun nombre de négociations par minute ;
la gateway seule le limite ([§4.5](#45-délais-et-limites)). Un poste qui dépasse un
quota est refusé, et peut réessayer à la fenêtre suivante. Orion exige ensuite `confirmation_timeout_secs` dans
`[1, 45]` et `psk_lifetime_secs = 86400` en `ml_kem` ou `0` en `static_psk` ;
une valeur hors borne est refusée, jamais corrigée.

En `ml_kem`, Orion décapsule le ciphertext, zéroïse la clé privée éphémère et
dérive le PSK.

Le profil temporaire passé au backend porte :

```text
preshared_key = PSK négocié
preshared_key_is_negotiated = true
```

Cette distinction est obligatoire. Un PSK négocié et un PSK statique occupent le
même slot WireGuard mais n'ont pas la même sémantique, et `validate()` refuse un
PSK d'exécution qui ne porte pas le drapeau.

### Étape 8 — preuve par WireGuard

Orion installe le profil temporaire sans démonter l'adaptateur et interroge le
backend toutes les 250 ms. La confirmation n'est autorisée que si la valeur brute
du dernier handshake est strictement postérieure à la référence d'Orion. Cette
référence suit la règle de l'état initial du
[§11.2](#112-ordre-des-opérations-au-commit) : établie à la pose du candidat
(« aucun handshake » si la pose recrée le pair, sinon relevée juste après la
pose), une référence inconnue fait échouer la preuve.

Après réception de la confirmation, Helios interroge à son tour le backend. Il
ne poursuit le commit que si la valeur brute du dernier handshake est
strictement postérieure à la référence mémorisée à l'étape 6, dans le même
délai. La signature du client autorise le commit mais ne vaut pas preuve
du plan de données ; la seconde observation, locale à la gateway, apporte cette
preuve. Une identité TLS/ML-DSA privée de la clé WireGuard peut encore provoquer
une pose candidate, mais jamais la committer ni relever le plancher.

### Étape 9 — commit et fermeture

Helios suit l'ordre normatif de [§11.2](#112-ordre-des-opérations-au-commit).
Orion vérifie le commit, ferme la connexion, puis déclare `TunnelState::Up`.
`Up` reste conditionné au commit vérifié ; la fermeture n'a aucun effet sur le
slot.

## 14. Plancher anti-downgrade

L'ordre de sécurité est :

```text
static_psk < ml_kem
```

Le plancher existe des deux côtés.

### Gateway

Chaque pair porte `minimum_key_negotiation_mode`. La gateway refuse une requête
sous ce plancher **avant** de poser un slot, avec `rejected` — la v4 répondait
`downgrade`, ce qui révélait le plancher d'un pair à qui savait le demander.

Un commit réussi élève le plancher au mode utilisé, et la persistance précède la
signature du commit ([§11.2](#112-ordre-des-opérations-au-commit)).

Le plancher ne redescend pas par hot-reload : la relecture de configuration
adopte le plancher runtime le plus fort. Une baisse exige une édition locale
explicite de `network.toml` puis un redémarrage de `heliosd`, qui supprime
l'état runtime plus fort.

### Orion

Seule la variante `HeliosKeyNegotiation` porte `minimum_mode`.
`ClientConfig::upsert` conserve le plancher le plus fort connu. Pour un profil
déjà enregistré comme Helios, supprimer le bloc `key_negotiation`, remplacer
son discriminant par `classic` ou réutiliser son identifiant stable dans un
profil `classic` est traité comme un downgrade et refusé.

La variante `ClassicWireGuard` ne porte aucun plancher v5 : elle ne participe
pas à l'ordre `static_psk < ml_kem`. Un utilisateur peut créer séparément un
profil `classic`, y compris vers le même endpoint, mais cette action crée un
nouvel identifiant de profil et l'IHM avertit explicitement que la protection
pré-WireGuard Helios ne s'applique pas. Elle ne modifie jamais implicitement le
profil Helios existant.

### Admission

Toute nouvelle admission reçoit `ml_kem` comme plancher, sans exception. La
règle v4 « sans certificat PQ, le défaut est `classic` » est supprimée : une
admission sans certificat PQ est refusée
([§19](#19-fin-des-chemins-hérités)).

Une admission vient de la console, de l'API d'administration, ou d'un objet
signé `CA-PQ` présenté au guichet ([§15.5](#155-guichet-denrôlement)), qui
n'accorde jamais `admin`.

## 15. Enrôlement

### 15.1 Principe

Cette section ne concerne que la variante `HeliosKeyNegotiation`. Un profil
`classic` utilise l'import de configuration WireGuard ordinaire : il ne reçoit
ni invitation Helios, ni certificats de négociation, ni document prétendant
avoir été admis par une gateway Helios.

**Aucune clé privée ne voyage, et une preuve de possession n'est pas une
autorisation.** Ce sont les deux règles de cette section.

En v4, `helios enroll` émettait la clé privée WireGuard, la clé privée TLS
et la clé privée ML-DSA du client, les plaçait dans le document `.orion` et
comptait sur DPAPI pour les sceller à l'import et sur l'opérateur pour détruire
le fichier. Le secret existait donc en clair, hors du poste destinataire, sur au
moins deux machines et un canal de transfert.

En v5, les trois clés privées du client naissent **sur le poste client**, dans
son stockage protégé, et n'en sortent jamais. Avant leur création, l'opérateur
émet une invitation signée, courte et à usage unique. Elle autorise une demande
précise vers une gateway précise ; une demande auto-signée isolée n'admet rien.

### 15.2 Déroulement

```mermaid
flowchart TD
    A["Opérateur — créer une invitation<br/>signée, ciblée, à usage unique"]
    B["Orion — vérifier hors bande<br/>l'empreinte CA-PQ et l'épingler"]
    C["Génère localement<br/>WireGuard, TLS, ML-DSA-87<br/>dans le stockage protégé"]
    D["Écrit une demande liée à l'invitation<br/>avec trois preuves de possession"]
    E["Opérateur — vérifier puis consommer<br/>l'invitation atomiquement"]
    F["Émet les certificats TLS et PQ<br/>liés aux clés publiques reçues"]
    G["Admet le pair<br/>heliosd peer add"]
    H["Écrit un .orion signé<br/>et lié au hash de la demande"]
    I["Orion — vérifier signature, liaison<br/>et clés privées locales"]

    A --> B --> C --> D --> E --> F --> G --> H --> I
```

« Inviter un poste… » dans Orion (« Astra › Enrôlement ») produit un `EnrollmentInvitation` public. Il
exige un domaine de confiance — créé dans Orion (« Astra › Coffre et clés »), puis
`heliosd init-trust-domain` — et la leaf PQ que la gateway sert sous `CA-PQ` :
sans domaine, il n'existe ni ancre à faire confirmer ni leaf à nommer.

| Champ | Contrainte |
| --- | --- |
| `format_version` | `1` |
| `protocol_version` | `5` |
| `invitation_id` | 16 octets aléatoires, non nuls |
| `gateway_wg_public_key` | 32 octets décodés |
| `gateway_certificate_fingerprint` | 32 octets |
| `server_name` | représentation canonique de §4.1 |
| `operator_ca_public_key` | clé ML-DSA-87 `CA-PQ` |
| `wireguard_proof_public_key` | clé X25519 éphémère dédiée, 32 octets |
| `not_before_unix`, `not_after_unix` | fenêtre positive de 24 heures au plus |
| `minimum_mode` | `ml_kem` |
| `allow_readmission` | faux par défaut, vrai seulement sur choix opérateur explicite |
| `operator_signature` | signature ML-DSA-87 `CA-PQ` |

À l'enrôlement initial, `gateway_certificate_fingerprint` initialise
`active_gateway_certificate_fingerprint` avec
`gateway_identity_epoch = 1`. Le slot suivant est absent.

La clé privée X25519 d'invitation et l'état `issued / consumed / revoked` sont
conservés sur le poste opérateur, en `0600`, sous
`~/.helios/enrollment-invitations`. La clé est détruite à la consommation, à
la révocation ou à l'expiration. Aucun processus ne veille sur le registre entre
deux commandes : une invitation expirée perd sa clé à la première commande qui
ouvre le registre ensuite (`invite`, `accept`, `list`, `revoke`), chaque fiche
étant réécrite sous son verrou de consommation. La gateway ne reçoit jamais
cette clé.

Orion importe l'invitation avant de générer ses clés. Il affiche l'empreinte
SHA-256 de `operator_ca_public_key` ; sa confirmation hors bande est
**bloquante**. Avant confirmation, aucune demande n'est produite et aucune CA
n'est considérée fiable. Après confirmation, la clé est épinglée localement et
la signature de l'invitation est vérifiée contre elle.

La demande d'enrôlement contient ensuite :

- la clé publique WireGuard ;
- la clé publique TLS et une CSR X.509 signée par la clé privée TLS ;
- la clé publique ML-DSA-87 et une auto-signature couvrant l'ensemble de la
  demande, qui prouve la possession de la clé privée correspondante ;
- le nom souhaité pour le pair ;
- l'identifiant et l'empreinte de l'invitation ;
- un `request_id` aléatoire de 16 octets et un horodatage compris dans la
  fenêtre de l'invitation ;
- une preuve de possession de la clé privée WireGuard.

WireGuard n'offre pas de signature. La preuve utilise donc **la clé X25519
éphémère de l'invitation**, jamais la clé WireGuard de la gateway :

```text
Z = X25519(client_wg_private_key, wireguard_proof_public_key)

wireguard_proof = HMAC-SHA-256(
  key = Z,
  data = "helios-key-negotiation-wireguard-pop-v5"
      || invitation_fingerprint:32
      || request_id:16
      || client_wg_public_key:32
      || SHA-256(tls_csr_der):32
      || SHA-256(client_ml_dsa_87_public_key):32
      || len(requested_name):u32 || requested_name
)
```

Orion vérifie la signature de l'invitation **avant** cette opération et refuse
un secret X25519 tout nul. L'opérateur recalcule `Z` avec la clé privée
éphémère conservée et la clé publique WireGuard demandée, compare le HMAC en
temps constant, puis détruit `Z`. Cette preuve lie la possession WireGuard aux
deux autres clés et à l'invitation sans réutiliser l'identité WireGuard de la
gateway dans un second protocole.

Elle ne contient aucun secret. Elle peut circuler par un canal non maîtrisé.

L'opérateur traite la demande dans cet ordre : invitation signée, ciblée,
vivante et encore `issued` ; auto-signature ML-DSA ; CSR TLS ; preuve
WireGuard ; politique et absence de réadmission interdite. Il marque ensuite
l'invitation `consumed` et synchronise ce registre **avant** d'émettre un
certificat ou de modifier l'admission. Un échec ultérieur exige une nouvelle
invitation : il ne rouvre jamais l'ancienne. Une invitation ne
réadmet une clé retirée par `peer remove` que si elle porte
`allow_readmission = true`. `heliosd peer add` et `POST /api/peers` la refusent sauf demande explicite
(`--allow-readmission`, `allow_readmission`), qu'Orion ne fait que si
l'invitation l'autorise. Une clé retirée est une clé dont le registre de
certificats a une fiche et que la table ne déclare plus ; la console compte
aussi une admission que le démon n'a pas encore enregistrée. Une admission qui
n'écrit pas la table retire la fiche ou le dépôt qu'elle venait de créer ;
interrompue entre les deux écritures (arrêt, requête abandonnée), elle les
laisse, et le réessai demande la réadmission. `POST /api/network` et
le fichier la rétablissent sous les certificats de sa fiche (§11.1) : voie de
réparation laissée à l'administrateur, décidée par le responsable.

« Accepter une demande… » dans Orion (« Astra › Enrôlement ») traite la demande, écrit les deux feuilles et
imprime la ligne `heliosd peer add` qui admet le pair ; Orion assemble le brouillon
public autour d'elles, puis le signe après avoir vérifié qu'il nomme les feuilles émises,
la `CA-PQ` et la gateway de l'invitation.

Le document `.orion` produit en retour contient le profil, le bloc public de
négociation — endpoint, `server_name`, CA TLS, certificat PQ gateway épinglé —
les deux certificats du client, `invitation_id`, `request_id` et l'empreinte de
la demande signée. Il ne contient **plus** de champ
`key_negotiation_identity`. Il n'est plus un secret ; il reste écrit en `0600`
par prudence, mais sa fuite ne compromet aucune clé.

À l'import, Orion exige une demande locale en attente dont les deux identifiants
et l'empreinte correspondent, puis retrouve dans son stockage protégé les clés
privées dont les clés publiques correspondent aux certificats reçus. Sans
correspondance, le brouillon s'affiche et nomme les clés attendues, mais reste
non connectable. La correspondance se fait toujours sur les clés et la demande,
jamais sur le nom. Il n'existe plus de pré-admission v5 d'une clé dépourvue de
preuve de possession.

### 15.3 Authentification du document

Les octets signés de l'invitation sont :

```text
"helios-key-negotiation-enrollment-invitation-v5"
|| format_version:u16 || protocol_version:u16
|| invitation_id:16
|| gateway_wg_public_key:32
|| gateway_certificate_fingerprint:32
|| len(server_name):u32 || server_name
|| len(operator_ca_public_key):u32 || operator_ca_public_key
|| wireguard_proof_public_key:32
|| not_before_unix:u64 || not_after_unix:u64
|| minimum_mode:u8 || allow_readmission:u8
```

Les octets auto-signés de la demande sont :

```text
"helios-key-negotiation-enrollment-request-v5"
|| format_version:u16 || protocol_version:u16
|| invitation_id:16 || invitation_fingerprint:32
|| request_id:16 || timestamp_unix:u64
|| len(requested_name):u32 || requested_name
|| client_wg_public_key:32
|| len(tls_csr_der):u32 || tls_csr_der
|| len(client_ml_dsa_87_public_key):u32 || client_ml_dsa_87_public_key
|| wireguard_proof:32
```

`requested_name` est UTF-8 NFC borné à 255 octets et la CSR DER à 16384 octets.
Les empreintes de l'invitation et de la demande sont le SHA-256 de leurs octets
signés suivis de leur signature ML-DSA-87 préfixée par `len:u32`.

Le document `.orion` porte une signature opérateur ML-DSA-87 produite par la
clé privée `CA-PQ`. Le document est du JSON UTF-8 ; la signature est calculée
sur la forme JCS de RFC 8785 de l'objet **sans** le champ `operator_signature` :

```text
"helios-key-negotiation-orion-document-v5"
|| len(jcs_document):u32
|| jcs_document
```

Le schéma refuse les champs inconnus et dupliqués. Il contient obligatoirement
`format_version = 5`, `invitation_id`, `request_id`, `request_fingerprint`,
`operator_ca_fingerprint`, `issued_at_unix` et tout le profil public. Toute
modification, y compris d'un champ que l'IHM n'affiche pas, invalide la
signature.

À l'import, Orion :

1. retrouve la CA épinglée lors de l'invitation et exige son empreinte dans le
   document — une CA fournie seulement par le document n'est jamais une ancre ;
2. vérifie la signature opérateur avant d'afficher le profil ;
3. vérifie la liaison avec la demande locale en attente et les trois clés
   publiques ;
4. refuse tout changement silencieux de la clé publique WireGuard gateway ou
   tout certificat PQ non autorisé par une transition valide de
   [rotation](ROTATION-CERTIFICATS.md). Une transition signée par la CA déjà
   épinglée et de génération consécutive est appliquée sans nouvelle
   confirmation ; tout autre changement exige une confirmation hors bande et
   un nouveau profil.

La confiance initiale n'est donc plus créée par un document qui apporterait à
la fois sa clé et sa preuve. Elle naît lors de l'import de l'invitation, par la
confirmation hors bande bloquante de l'empreinte `CA-PQ`, puis le document de
retour est vérifié sous cette ancre déjà épinglée.

### 15.4 Gateway

`heliosd init-key-negotiation` lit les CA clientes publiques, génère une clé TLS
gateway et une clé **ML-DSA-87** gateway, scelle les deux clés privées au TPM et
produit `GatewayBootstrapRequest`, demande publique signée par la nouvelle clé
et liée à la clé WireGuard gateway. Il ne produit aucune leaf PQ. Le poste
opérateur vérifie la preuve de possession, exige les deux credentials de
`CampaignScope::GatewayBootstrap`, puis émet la leaf PQ sous `CA-PQ` par
« Amorcer la gateway… » dans Orion (onglet *Domaine*). `heliosd init-trust-domain` reçoit
ensuite cette leaf publique, la vérifie sous l'ancre fournie et refuse une leaf
auto-signée avant de créer le registre d'époque 1. Aucune clé privée ne revient
vers la gateway ; l'échange se fait par fichiers, avant qu'Astra possède un
registre ou un canal en ligne.

L'identité est chargée une fois au démarrage. Une rotation exige
`systemctl restart heliosd` ; le démarrage journalise l'empreinte servie et la
date d'écriture du fichier. La transition est distribuée et synchronisée avant
ce redémarrage ; l'ordre complet est défini par la
[spécification de rotation](ROTATION-CERTIFICATS.md).

### 15.5 Guichet d'enrôlement

Ajouté par l'[ADR-010](../adr/ADR-010-GUICHET-D-ENROLEMENT.md). Il remplace le
transport des étapes d'admission et d'export quand l'opérateur ajoute son propre
poste ; l'invitation, la demande, la consommation et le document sont ceux des
§15.2 et §15.3.

La gateway qui a un domaine de confiance écoute en QUIC sur son port de guichet
(UDP 51822 par défaut, `enrolment_door = false` le ferme), ALPN
`helios-enrolment/1`, sans certificat client. Le port de négociation garde son
mTLS.

1. Orion lit l'identité du guichet et vérifie le certificat PQ sous la `CA-PQ`
   de son coffre, puis son nom et sa clé WireGuard contre le relais de domaine.
2. Sous une seule ouverture du coffre, il signe l'invitation, reçoit la demande
   du poste, la consomme, émet les certificats et signe l'**admission** : domaine,
   époque, gateway, `invitation_id`, `request_id`, nom, clé, certificats,
   `allow_readmission`, fenêtre de 15 minutes au plus.
3. La gateway vérifie la signature, le domaine, l'époque, sa clé, la fenêtre et
   le certificat PQ du poste ; elle enregistre `request_id`, puis admet par le
   même écrivain que `peer add`, **jamais avec `admin`**, au plancher `ml_kem`.
   Une clé retirée exige `allow_readmission`.
4. Elle répond par l'export d'enrôlement, signé par sa clé ML-DSA-87 sur
   l'empreinte de l'admission et les octets de l'export.
5. Orion vérifie cette signature **avant** de lire l'export, puis le contrôle
   comme un export transporté à la main, et signe le document.

La même admission renvoyée rend le même export tant que le pair est admis. Tout
refus est le même ; le motif va au journal de la gateway. Les octets signés sont
préfixés par leur domaine ([CRYPTO-SPEC §6](../engineering/CRYPTO-SPEC.md#6-enrôlement)).

### 15.6 Code d'appareil

Ajouté par l'[ADR-011](../adr/ADR-011-CODE-D-APPAREIL.md). Il enrôle un appareil
sans coffre, sans fichier transporté. La dérivation du code et le dépôt signé
sont au [CRYPTO-SPEC §6.7](../engineering/CRYPTO-SPEC.md#67-dépôt-de-code-dappareil).

1. L'opérateur ouvre son coffre, signe une invitation de 15 minutes au plus et
   son dépôt, et les remet au guichet (§15.5). Le code s'affiche.
2. Le nouvel appareil dérive du code l'identifiant, lit l'invitation et vérifie
   son MAC. La `CA-PQ` qu'elle porte devient son ancre : elle remplace sur ce
   chemin la comparaison hors bande de l'empreinte.
3. Il dépose sa demande, son MAC et le jeton.
4. L'opérateur lit les demandes et écarte celles dont le MAC est faux. Deux
   demandes justes et différentes annulent le code.
5. Après une seconde ouverture du coffre, sous le nom demandé, il consomme
   l'invitation, fait admettre (§15.5), signe le document et le dépose.
6. Le nouvel appareil lit le document avec le jeton et le vérifie sous son
   ancre avant de l'importer.

La porte garde en mémoire quatre codes au plus et quatre demandes par code ; un
redémarrage les oublie. Elle ne détient ni le code ni la clé des MAC.

## 16. Hygiène mémoire

La zéroïsation n'est plus laissée aux destructeurs par défaut. Chaque secret
listé ci-dessous est tenu dans un conteneur à effacement et effacé au moment
indiqué.

| Secret | Effacé |
| --- | --- |
| clé privée ML-KEM éphémère | immédiatement après décapsulation, avant la dérivation |
| secret partagé ML-KEM | après `HKDF-Extract`, avant l'expansion |
| `PRK` HKDF | après `HKDF-Expand` |
| PSK négocié, côté Orion | à la déconnexion, au remplacement, à la désinstallation |
| PSK négocié, côté gateway | au retrait du slot, quelle qu'en soit la cause |
| slot précédent conservé pour rollback | à la signature du commit, ou après restauration |
| PSK statique chargé en mémoire | à l'arrêt du processus |
| clé HMAC de l'engagement PSK statique | après calcul, des deux côtés |
| clés privées descellées du TPM | à l'arrêt du processus |

Trois règles complètent le tableau :

1. Aucun secret n'est copié dans une structure `Clone` dérivée sans conteneur à
   effacement. Une dérivation automatique de `Clone` sur un type portant un
   secret est un défaut.
2. Aucun secret n'apparaît dans un message d'erreur, un `Debug`, un message de
   journal, ni dans un buffer JSON. Les types portant des secrets implémentent
   `Debug` manuellement en masquant la valeur.
3. Le tampon JSON de sérialisation d'un message est effacé après envoi lorsqu'il
   a contenu un engagement ou du matériel de mode.

## 17. Propriétés de sécurité

### 17.1 Tableau des propriétés

| Propriété | Mécanisme |
| --- | --- |
| protection du premier handshake | ML-KEM-1024 avant WireGuard |
| substitution de `kem_public_key` | signature ML-DSA-87 de la requête |
| substitution du ciphertext | signature ML-DSA-87 de la réponse |
| confusion de pair | clés WireGuard des deux bouts dans la requête, la réponse et le HKDF |
| **rejeu d'une requête authentifiée** | **challenge gateway à usage unique, consommé atomiquement** |
| **rejeu vers une autre gateway** | **gateway visée signée et vérifiée avant toute pose** |
| réponse d'une autre transaction | `transaction_id` et challenge vérifiés des deux côtés |
| changement de mode | mode signé et comparaison stricte |
| modification de l'horodatage | horodatage couvert par ML-DSA-87 |
| **corrélation de deux sessions `static_psk`** | **engagement HMAC lié à la transaction** |
| **recherche exhaustive sur un PSK statique** | **32 octets issus d'un pipeline TRNG → DRBG** |
| **énumération des pairs par les erreurs** | **connexion liée au pair par mTLS, trois codes publics, motifs au journal protégé** |
| **immobilisation par délai signé** | **`confirmation_timeout_secs` strictement refusé hors borne** |
| source UDP falsifiée | Retry QUIC avant TLS |
| abus CPU par source réelle | limites par IPv4/préfixe IPv6, identité et plafond global |
| rétention des permis QUIC | une phase par connexion, échéance absolue non renouvelable et 32 places au plus par adresse |
| concurrence par pair | génération et sérialiseur commun à toutes les mutations |
| PSK annoncé avant pose | installation gateway avant réponse |
| confirmation sans clé WireGuard | progression du handshake vérifiée sur le backend gateway |
| **état incohérent après commit** | **point de non-retour unique, aucun rollback après signature** |
| **vieillissement d'un PSK** | **durée de vie de 24 h et renouvellement complet** |
| **slot conservé pour un pair disparu** | **récupération à 300 s d'âge de handshake** |
| **tunnel mort après redémarrage gateway** | **renégociation Orion à 150 s d'âge de handshake** |
| **retrait demandé par un autre pair** | **VIP source résolue vers la clé WireGuard admise, puis certificat et signature ML-DSA-87 du même pair** |
| **ancien retrait rejoué contre un nouveau tunnel** | **`installed_transaction_id` propriétaire et génération courante obligatoires** |
| fuite après la perte d'un tunnel établi | adaptateur conservé, paquets rejetés ; après l'échec affiché d'une connexion demandée, l'accès est rendu par choix (ADR-001 §3 bis) |
| downgrade réseau | planchers persistants des deux côtés |
| vol du fichier d'identité Windows | DPAPI lié au compte |
| **fuite de clé privée à l'enrôlement** | **aucune clé privée dans le document** |
| **demande d'enrôlement non autorisée ou rejouée** | **invitation opérateur ciblée, expirante et consommée atomiquement** |
| **absence de possession WireGuard** | **challenge X25519 opérateur dédié et HMAC lié aux trois clés** |
| **substitution du document d'enrôlement** | **CA épinglée avant la demande, signature JCS et hash de la demande** |

Les lignes en gras sont celles que la v4 n'avait pas, ou n'avait qu'en partie.

### 17.2 Rôle résiduel de l'horodatage

Le `timestamp_unix` de la requête de négociation reste signé, vérifié dans une
fenêtre de ±30 secondes et lié à la dérivation. Le `release` interne de §7.5
n'en porte pas. L'horodatage n'est **plus** présenté comme le mécanisme
anti-rejeu principal.

Son rôle en v5 est double :

- écarter une requête retardée avant toute vérification cryptographique, par
  un calcul vérifié qui ne déborde sur aucune valeur `u64` ;
- rendre visible une erreur d'exploitation, typiquement une horloge de poste
  dérivée, avec un message interne qui **nomme l'horloge**.

La défense anti-rejeu est le challenge. C'est lui qui rend le rejeu impossible
et non simplement improbable.

### 17.3 Ce que le protocole ne prétend pas

- Il n'empêche pas un déni de service par botnet ou par saturation de la bande
  passante.
- Il ne détecte pas **immédiatement** la disparition brutale d'un client : cinq
  minutes d'âge de handshake, et rien du tout si le pair n'a pas de keep-alive
  persistant ([§12.4](#124-récupération-dun-slot-sans-client)).
- Il ne garantit pas que les deux bouts s'accordent sur le verdict d'une
  transaction : la perte du commit est tolérée, pas empêchée
  ([§11.5](#115-perte-du-commit--divergence-tolérée)).
- Il ne lie pas la réponse de la gateway à toute la requête : elle signe
  notamment la transaction et le challenge ([§8.3](#83-réponse)), mais pas la
  clé ML-KEM, le nonce ni l'horodatage du client. Même si la clé ML-DSA de la
  gateway est intacte, la garantie qu'une réponse vérifiée par Orion répond à
  une requête que la gateway a acceptée cesse si trois clés ont fui ensemble :
  la clé ML-DSA du client, sa clé TLS et la clé TLS de la gateway. Qui les tient
  peut s'interposer et faire vérifier à Orion la réponse à une autre requête. En
  `ml_kem`, les deux PSK diffèrent alors et la négociation échoue ; sans la clé
  WireGuard du client, rien n'est committé.
- Il ne renouvelle pas un PSK sans interrompre brièvement le trafic
  ([§12.3](#123-politique-de-renouvellement)).
- Il ne révoque pas par CRL ni OCSP ; retirer un accès se fait par
  `helios peer remove`.
- Il ne protège pas un poste compromis sous le compte de l'utilisateur.
- Il ne tunnelle pas le DNS du client.
- Il ne rend pas tous les chemins de rejet strictement constants en temps ; il
  empêche l'identité admise de choisir un autre pair à sonder et borne le nombre
  de mesures possibles ([§5.3](#53-erreurs-publiques)).

## 18. Migration v4 → v5

La v5 est incompatible sur tous les axes à la fois : ALPN, version applicative,
domaines de signature, format du certificat PQ, algorithme de signature,
empreintes admises et format du document d'enrôlement.

Il n'y a **pas** de double pile. Servir la v4 et la v5 sur le même port
maintiendrait en vie la fenêtre de rejeu que la v5 existe pour fermer, et
doublerait la surface d'attaque du parseur. Un ALPN, une version, un chemin.

Procédure, dans cet ordre :

1. Émettre une nouvelle CA opérateur `CA-PQ` en ML-DSA-87, à côté de l'ancienne,
   dans `~/.helios/certs/internal-ca`. La CA TLS est inchangée.
2. Avec l'outil v5, préparer sur la gateway l'identité ML-DSA-87 et son
   certificat lié à la clé WireGuard dans un **chemin de staging distinct**, sans
   remplacer les fichiers v4 et sans redémarrer le démon. Une reprise imprévue
   de la v4 reste donc possible. Rapatrier le certificat public et vérifier son
   empreinte ; aucun profil v5 n'est encore distribué.
3. Produire une invitation v5 par poste, la distribuer, faire confirmer hors
   bande l'empreinte de la nouvelle CA et recueillir les demandes liées
   ([§15.2](#152-déroulement)). Cette étape ne coupe rien et peut se faire
   pendant que la v4 tourne.
4. Consommer les invitations, produire les documents `.orion` v5 liés aux
   demandes correspondantes, sans les distribuer.
5. Sur la gateway, déployer le binaire v5, promouvoir atomiquement l'identité de
   staging, puis exécuter `systemctl restart heliosd`. Il charge l'identité
   préparée à l'étape 2.
   **Tous les clients Helios v4 de cette gateway sont coupés à partir de ce
   point.** Les profils `classic` dirigés vers des hôtes WireGuard génériques
   ne sont ni migrés ni interrompus par cette opération.
6. Distribuer les documents `.orion` v5 et les importer.
7. Vérifier qu'aucune admission ne porte plus d'empreinte au format hérité,
   puis retirer l'acceptation de l'ancienne CA.

Les étapes 5 et 6 forment la fenêtre d'indisponibilité. Elle dure le temps de
l'import sur chaque poste, pas davantage, et les documents de l'étape 4 doivent
être prêts avant qu'elle ne s'ouvre.

L'outillage v5 expose ces deux gestes séparément :
`init-key-negotiation --staging-dir <répertoire>` produit et synchronise le lot
sans toucher à l'identité active ; `promote-key-negotiation --staging-dir
<répertoire>` vérifie à nouveau le lot, remplace atomiquement les fichiers
publics et scellés, puis synchronise leur répertoire. Aucun script ne reproduit
ces renommages à la main.

La CA opérateur n'est jamais remplacée à la légère : la gateway n'en épingle
qu'une, et une CA fabriquée ailleurs par un script qui ne la trouve pas
couperait tous les clients admis.

## 19. Fin des chemins hérités

La v5 n'embarque aucun calendrier de sécurité dépendant de l'horloge. Sa bascule
est déjà coupante et réémet tous les certificats ; maintenir temporairement des
chemins hérités dans le nouveau parseur n'apporterait donc aucune continuité.
Cette fermeture du parseur v5 ne supprime pas la capacité WireGuard générique
d'Orion, qui demeure un chemin produit distinct.

| Entrée | Traitement cible |
| --- | --- |
| empreinte PQ issue de `serde_json` | refus au chargement de `network.toml` |
| `mode = classic`, valeur filaire `0x00` ou valeur réservée dans un message v5 | refus au décodage et à l'admission v5 |
| profil Orion explicite `type = classic` | accepté comme profil WireGuard générique ; aucun appel au protocole v5 |
| ancien profil sans bloc `key_negotiation` et sans ancre Helios | importé une fois comme `type = classic`, puis réécrit avec le discriminant explicite |
| profil connu comme Helios dont le bloc `key_negotiation` a disparu | refus comme downgrade ; jamais reclassé automatiquement en `classic` |
| certificat PQ v1 / ML-DSA-65 présenté au chemin Helios v5 | refus avant admission |
| document `.orion` Helios v5 sans invitation et demande liées | brouillon non connectable, jamais importé comme confiance |
| `POST /api/provision` (PSK ML-KEM posé depuis le tunnel) pour un pair qui porte une identité ou un plancher v5 | refus `409` sans dérivation ni écriture : le PSK de ce pair appartient à la machine d'état du §11, que ce chemin contournait |

Un ancien profil est « connu comme Helios » dès qu'il porte ou a porté, sous le
même identifiant stable, une ancre de négociation : certificat gateway, identité
cliente, port de négociation, empreinte PQ ou plancher. La classification ne se
fait donc jamais sur la seule absence actuelle d'un champ. Cette règle ferme le
downgrade par suppression tout en conservant l'import des configurations
WireGuard génériques existantes.

Une admission sans certificat PQ est refusée ; toute nouvelle admission reçoit
`ml_kem` comme plancher. Le mode `static_psk` reste un mode v5 explicite pour les
déploiements qui possèdent déjà ce secret hors bande, mais aucune admission
automatique ne le choisit.

L'audit du parc Helios est un **prérequis de bascule**, pas une échéance future :
`helios peer list` doit montrer les invitations consommées, les empreintes
v2 et un plancher compatible pour tous les pairs avant le redémarrage v5.

## 20. Plan de validation

La v4 était prouvée sur ce qui se teste en WSL2 et supposée sur le reste. La v5
ne peut pas être déclarée implémentée sans les essais suivants.

### 20.0 Essais bloquants

La plupart des essais de ce chapitre valident du code déjà écrit. Un seul avait
été posé comme préalable à l'écriture du code correspondant, parce qu'il peut
invalider une décision de conception plutôt qu'une implémentation :

| Verrou | Ce qu'il conditionne | Si l'essai échoue |
| --- | --- | --- |
| renouvellement à chaud avec trafic actif ([§20.2](#202-ce-qui-exige-les-machines-cibles)) | toute la politique de renouvellement de [§12.3](#123-politique-de-renouvellement) | bascule vers la renégociation complète sur le port public, pré-définie en §12.3 |

**Essai bloquant levé par décision du 2026-10-09 ; la mesure V1 se fait sur le
code de production via l'action manuelle ; le repli §12.3 reste l'issue si V1
échoue.** Le risque que ce verrou couvrait — découvrir un défaut de conception à
travers une implémentation qui le masque — est assumé : le chemin de production
est écrit d'abord, et la mesure V1 le juge ensuite sur cible. Tant que V1 n'a pas
été exécutée avec un verdict PASS sur chaque critère, le renouvellement en place
est livré mais **non validé**.

Aucun autre essai n'est bloquant en ce sens. Tous restent obligatoires avant de
déclarer la v5 implémentée.

### 20.1 Ce qui se prouve en WSL2

- dérivation identique des deux côtés, sur les deux modes ;
- refus de `classic`, de `0x00` et de toute valeur de mode réservée dans chaque
  message, parseur, admission et bloc de profil **Helios v5** ;
- connexion réussie d'un profil Orion `type = classic` à un serveur WireGuard
  générique, en vérifiant qu'aucun socket QUIC, challenge, certificat de
  négociation ou plancher v5 n'est utilisé ;
- coexistence d'un profil `classic` et d'un profil Helios vers le même endpoint
  sous deux identifiants distincts ; suppression du bloc Helios, changement de
  discriminant ou réutilisation de son identifiant refusés comme downgrade ;
- import d'un ancien profil WireGuard sans ancre Helios comme `classic`, mais
  refus de reclasser ainsi un profil qui porte ou a porté une ancre Helios ;
- refus d'un profil `classic` mélangé à un port, certificat, plancher ou autre
  champ Helios, sans ignorer silencieusement le champ surnuméraire ;
- rejet d'un challenge absent, expiré, inconnu, ou déjà consommé ;
- **duplication de challenge** : deux requêtes concurrentes portant le même
  challenge, une seule acceptée ;
- second `challenge_request`, seconde requête de négociation, message hors
  ordre ou second flux : fermeture sans renouveler challenge ni
  échéance ;
- rétention des permis : 128 connexions lentes sont toutes libérées à leur
  échéance absolue ; un flux de paquets ne la repousse pas ; 0-RTT et reprise
  TLS sont refusés ;
- places par adresse : une adresse qui tient sa part est refusée, une autre ne
  l'est pas, et la fin d'une connexion rend sa place ;
- limite réseau : plusieurs adresses d'un même préfixe IPv6 `/64` partagent le
  même budget ; après mTLS, plusieurs adresses d'un même pair partagent aussi
  son budget ;
- rejet d'une requête nommant une autre gateway — clé WireGuard, `server_name`
  ou empreinte de certificat ;
- **rejeu inter-gateway** : deux instances `heliosd` distinctes partageant la
  même `CA-PQ` ; une requête authentique pour l'une est refusée par l'autre ;
- engagement `static_psk` : deux négociations avec le même PSK produisent deux
  engagements différents ; un engagement d'une transaction est refusé dans une
  autre ;
- refus d'un PSK statique dont la longueur décodée n'est pas 32 ;
- refus de clés ML-KEM de 1568 octets qui échouent au contrôle d'entrée FIPS
  203, de ciphertexts non valides et des représentations base64/hex non
  canoniques ;
- chaque certificat et message ML-DSA-87 accepté avec le `ctx` exact de §8,
  puis refusé avec `ctx = ""`, le contexte d'un autre type, un NUL final ou
  HashML-DSA, y compris sous une signature `CA-PQ` cryptographiquement valide ;
- l'un des deux mécanismes DRBG autorisés, fourni par la bibliothèque
  cryptographique, refusant toute sortie après échec de la source plateforme ou
  du reseed, avec au plus `2^20` appels entre deux apports d'entropie,
  réinstanciation ou reseed dans l'enfant après fork, et aucun octet partiel
  rendu en erreur ; fournisseur absent, CTR-DRBG ni dérivé ni semé en pleine
  entropie, et DRBG applicatif maison refusés ; une valeur nulle filtrée ne
  compte jamais comme un succès du générateur ;
- horodatages `0`, `u64::MAX`, juste dans et juste hors de la fenêtre : aucun
  overflow ni panic, résultat déterministe ;
- `confirmation_timeout_secs` hors de `[1, 45]` refusé par Orion, même signé ;
- `psk_lifetime_secs` différent de `86400` en `ml_kem` ou de `0` en
  `static_psk` refusé par Orion, même signé ;
- uniformité des codes d'erreur : chaque cause de refus produit exactement
  `rejected` sur le fil, ferme la connexion et garde un motif distinct au journal ;
- une identité TLS admise ne peut demander ni mesurer le traitement d'une
  autre clé WireGuard ;
- admission, chargement et hot-reload refusent une empreinte TLS ou PQ déjà
  liée à une autre clé WireGuard ;
- rollback avant commit sur chacune des causes de
  [§11.3](#113-causes-de-rollback) ;
- **fausse confirmation** : un client possédant TLS et ML-DSA mais incapable de
  faire progresser le handshake WireGuard ne commit pas, ne relève pas le
  plancher, rollbacke et entre en repos dix secondes ;
- **preuve bilatérale** : la confirmation cliente sans progression de
  l'observation gateway échoue, et réciproquement le client n'envoie pas de
  confirmation sans sa propre progression ;
- **matrice de courses générationnelles** : `preparing` en concurrence avec
  un `release` dans le tunnel, timeout, échéance, récupération,
  hot-reload et `peer remove`. Le résultat respecte les priorités de §11.1 ; un
  callback obsolète ne touche jamais le backend et une révocation n'est jamais
  annulée par rollback ;
- **absence de rollback après signature du commit** : une erreur d'envoi laisse
  le slot posé ;
- **perte de la réponse et perte du commit** : le client renégocie, le
  remplacement atomique remet les bouts en phase ;
- **divergence après perte du commit**, cas par cas de
  [§11.5](#115-perte-du-commit--divergence-tolérée) : les deux PSK sont
  identiques, le plancher gateway est monté, Orion compte l'échec, et la
  renégociation converge ; un test vérifie aussi que le journal gateway nomme
  côte à côte l'élévation du plancher et l'échec d'envoi du commit ;
- **plancher monté puis mode client abaissé** : la connexion suivante est
  refusée par `rejected`, et `helios peer list` expose le plancher qui
  l'explique ;
- **redémarrage de `heliosd` au milieu d'une négociation**, et séparément
  **après le commit** : dans le second cas, tous les slots négociés doivent être
  vides au retour, l'état ne doit pas prétendre le contraire, et l'événement
  doit être journalisé ;
- **renégociation Orion sur vieillissement du handshake** : simulée par un
  backend dont l'âge de handshake est piloté, elle se déclenche à 150 s, reste
  bornée à trois tentatives et journalise la cause comme vieillissement, non
  comme échec de négociation ;
- **récupération gateway sur vieillissement du handshake** : déclenchée à 300 s,
  jamais avant, et sans jamais confondre son seuil avec les 150 s de
  `HANDSHAKE_STALE_AFTER_SECS` qui décident de l'état du tunnel ;
- **keep-alive garanti par la gateway** : l'admission d'un pair négocié écrit un
  intervalle non nul, un `0` explicite est refusé, et le chargement comme la
  relecture à chaud d'un `network.toml` portant un pair négocié sans keep-alive
  échouent en nommant le pair ;
- `release` en `ml_kem` sur l'API interne : corps refusé au-delà de 32 Kio,
  source inconnue refusée avant ML-DSA, VIP liée à un autre pair refusée, clé
  gateway différente refusée, signature invalide refusée, retrait effectif du
  propriétaire `committed`, idempotence et no-op pour un identifiant périmé,
  un slot statique ou un état `preparing` ;
- déconnexion Orion : aucun socket QUIC nouveau, tentative HTTP bornée à deux
  secondes avant `down()`, puis zéroïsation de sa copie et démontage même sans
  réponse ;
- durée de vie du PSK : renouvellement déclenché à 80 % de la durée ou du
  plafond de 100 Gio, retrait ferme à 24 h ou 100 Gio, sans extension après
  recul d'horloge ou suspension simulée ;
- enrôlement : invitation expirée, rejouée, révoquée, ciblant une autre gateway
  ou déjà consommée refusée ; `allow_readmission` exigé après révocation ;
- preuve de possession WireGuard fausse ou secret X25519 nul refusés ; CSR et
  auto-signature ML-DSA doivent lier les trois mêmes clés ;
- document `.orion` substitué, signé par une CA apportée seulement par lui-même,
  lié à une autre demande ou modifié après JCS refusé ;
- matrice complète de rotation gateway, client, `CA-PQ`, `CA-TLS` et révocation
  urgente définie au [§14 de la spécification dédiée](ROTATION-CERTIFICATS.md#14-plan-de-validation) ;
- **réutilisation du `client_nonce`** : deux transactions du même client portant
  le même nonce produisent deux PSK différents, ce qui vaut vérification de
  l'argument de [§7.1](#71-requête-client) ;
- borne de trame : le pire cas ML-DSA-87 tient sous 64 Kio, vérifié par un test
  et non par calcul ;
- **fuzzing** des trames JSON — enveloppe, longueur, champs inconnus, tableaux
  de taille incorrecte — et du parseur de certificats PQ ;
- interopérabilité QUIC gateway/Orion sur socket réel, avec le vrai handler et
  le vrai client ;
- zéroïsation : chaque conteneur de [§16](#16-hygiène-mémoire) est vérifié par
  un test qui inspecte le tampon après libération, là où c'est observable.

### 20.2 Ce qui exige les machines cibles

Ces essais sont target-only et suivent
[docs/testing/TESTING.md](../testing/TESTING.md). Aucun ne peut être remplacé par
une compilation WSL2.

- pose réelle du slot sur le **noyau WireGuard** de la gateway, et lecture du
  compteur de handshake ;
- pose réelle sur **WireGuard-NT** sous Windows ;
- **renouvellement à chaud d'un PSK sur un tunnel monté, avec trafic actif
  (V1, [§20.0](#200-essais-bloquants)).** C'est l'essai de ce document qui peut
  invalider une décision de conception plutôt qu'une implémentation. Levé comme
  préalable par la décision du 2026-10-09, il se mène sur le **code de
  production**, via l'action « Renouveler la clé post-quantique », sur le noyau
  Linux et sur WireGuard-NT, et se juge sur le tableau de critères de
  [§12.3](#123-politique-de-renouvellement) : handshake sous 5 secondes après la
  réinitialisation et observé **sur les deux backends**, interruption sous une
  seconde, aucune session TCP rompue, vingt renouvellements consécutifs réussis.
  À défaut, le renouvellement devient la renégociation complète sur le port public définie en §12.3.
  Le rejeu sur un chemin dégradé — perte de paquets et latence injectées, là
  où la marge du délai de confirmation se consomme — est écarté par décision du
  24 octobre 2026 : ce n'est pas un cas d'usage visé, et un renouvellement qui
  n'y aboutit pas laisse l'ancienne clé en place jusqu'à son échéance et
  reprogramme un essai. La recette est dans
  [TESTING](../testing/TESTING.md#renouvellement-du-psk-à-chaud-v1). Doivent
  aussi être vus sur cible : le comportement de `remove_peer` puis
  `configure_peer` sur le noyau et sur WireGuard-NT, et la règle de pare-feu
  réelle du port de négociation sur `wg_iface` ;
- **redémarrage de `heliosd` sous des tunnels montés** : chaque client doit
  renégocier de lui-même en moins de trois minutes, sans geste utilisateur, et
  le journal des deux côtés doit nommer le vieillissement du handshake ;
- **récupération d'un slot après arrêt brutal d'un client** : poste éteint sans
  `release`, slot retiré à 300 s, vérifié sur le plan de données réel et non sur
  l'état interne de la gateway ;
- **libération dans un tunnel réel** : la requête atteint l'API avant
  `down()`, le slot est retiré même si la réponse HTTP ne revient pas après la
  modification du PSK, et aucune route physique ni socket QUIC public n'est
  utilisé en repli ;
- **scellement TPM réel** de l'identité ML-DSA-87 gateway, dont la taille de clé
  privée passe de 4032 à 4896 octets ;
- **DPAPI réel** : génération des trois clés privées clientes dans le stockage
  protégé et rechargement après redémarrage du poste ;
- comportement réseau d'une installation publique : Retry, fragmentation du
  matériel PQ à 1200 octets, MTU capturé par l'interface WireGuard ;
- coupure WAN de plus de 35 secondes sur un tunnel monté : **le tunnel doit
  survivre**, ce qui n'était pas le cas en v4 et constitue le bénéfice
  fonctionnel de la fermeture de QUIC. La même coupure prolongée au-delà de
  cinq minutes doit, elle, aboutir à une récupération propre des deux côtés,
  puis à une reconnexion.

Aucune de ces lignes ne doit être cochée depuis WSL2.

## 21. Limites connues

Rassemblées ici pour qu'aucune ne dépende d'une lecture attentive de la section
où elle apparaît. Chacune dit ce qui est hors périmètre, **pourquoi**, et ce qui
la débloquerait.

**La détection d'un client disparu tombe à cinq minutes.** Contre trente-cinq
secondes en v4. Le signal vient du plan de données au lieu d'un lien de
contrôle, et il ne peut pas être plus rapide sans traiter une coupure réseau
ordinaire comme une disparition. Débloquer une détection plus fine supposerait
un canal de contrôle permanent — exactement ce que la v5 supprime, et pour de
bonnes raisons.

**La vivacité dépend du keep-alive, mais cette dépendance n'est plus
silencieuse.** Sans keep-alive persistant, il n'y aurait aucune détection du
tout — ni récupération gateway, ni renégociation client. Plutôt que d'en faire
une consigne d'exploitation, la gateway pose elle-même le keep-alive sur chaque
pair négocié, l'admission refuse d'en écrire un sans, et le chargement de la
configuration valide la règle
([§12.1](#le-keep-alive-nest-pas-une-consigne-cest-une-pose)). Ce qui reste
hors de portée : un client qui désactiverait le sien conserve la détection,
puisque les handshakes que la gateway observe viennent de ses propres
keep-alives — mais il perdrait la traversée de NAT, ce qui est son problème et
se voit immédiatement.

**Le `release` est best-effort.** Il suppose un arrêt propre d'Orion et un
tunnel encore capable de joindre l'API interne. Aucune reprise n'est tentée,
et surtout aucun second QUIC public n'est ouvert en repli : le PSK retombe sur
la récupération par vieillissement. La réponse HTTP peut disparaître quand la
gateway vide le slot qui transportait cette réponse ; Orion ne la traite donc
jamais comme une condition de déconnexion.

**Les deux bouts peuvent diverger sur le verdict d'une transaction.** La perte
du commit est tolérée et non empêchée
([§11.5](#115-perte-du-commit--divergence-tolérée)). Ce n'est pas un manque
d'effort : le problème des deux généraux n'a pas de solution par échange de
messages, et la v5 choisit délibérément quel côté porte l'ambiguïté.

**Un renouvellement de PSK interrompt brièvement le trafic.** La preuve exigée
par le protocole impose de forcer un handshake, donc de réinitialiser la session
WireGuard. L'interruption vaut un handshake ; la supprimer demanderait deux
slots PSK simultanés par pair, ce que WireGuard n'offre pas.

**Et cette interruption n'est pas encore mesurée.** Le renouvellement en place
est écrit depuis le 2026-10-09, mais le raisonnement de
[§12.3](#123-politique-de-renouvellement) sur le comportement de WireGuard n'a
pas été confronté à un plan de données réel : la mesure V1 reste à mener sur
cible, sur le noyau Linux et sur WireGuard-NT, avec le code de production
([§20.0](#200-essais-bloquants), [§20.2](#202-ce-qui-exige-les-machines-cibles)).
Son échec choisirait la renégociation complète sur le port public, pré-arbitrée en §12.3, plutôt
qu'une suppression de la preuve. Tant qu'elle n'est pas faite, aucun chiffre
d'interruption ne doit être cité.

**Un redémarrage de `heliosd` coupe tous les tunnels négociés de cette
gateway.** Les PSK négociés ne sont pas persistés, et ce choix est volontaire.
Les clients Helios se réparent seuls en moins de trois minutes
([§12.5](#125-redémarrage-de-la-gateway)), mais la coupure est réelle et n'est
pas annoncée. Un tunnel `classic` vers un autre hôte WireGuard ne dépend pas de
ce démon.

**La migration v4 → v5 coupe tout le parc Helios de la gateway et impose son
ré-enrôlement complet.** Certificats réémis en ML-DSA-87, format du document
d'enrôlement changé, aucune double pile Helios. La fenêtre d'indisponibilité
court du redémarrage de la gateway à l'import du dernier profil
([§18](#18-migration-v4--v5)). Elle se réduit en préparant tous les documents
avant, pas autrement. Les profils `classic` vers des hôtes WireGuard génériques
sont hors de cette migration et continuent d'utiliser leur chemin direct.

**La confiance initiale exige encore un humain.** La CA est épinglée lors de
l'invitation, avant la demande et avant le document final ; elle n'est plus
auto-authentifiée par ce dernier. Le premier contrôle reste toutefois une
empreinte confirmée hors bande, et sa valeur dépend d'un opérateur qui la lit
réellement. Le débloquer exigerait une ancre déjà distribuée par l'installation
d'Orion ou une attestation d'entreprise.

**L'enrôlement gagne un aller-retour et un registre opérateur.** L'invitation
précède la demande et sa clé X25519 éphémère doit rester disponible jusqu'à la
consommation. Perdre ce registre ne fuit aucun secret client, mais invalide les
invitations en attente ; l'opérateur doit en émettre de nouvelles.

**Les refus ne sont pas tous constants en temps.** L'identité TLS ne peut sonder
que son propre pair, les réponses ont la même forme et le nombre de mesures est
borné, mais une différence de coût entre validation syntaxique et ML-DSA reste
observable. La supprimer complètement demanderait d'exécuter les opérations
les plus coûteuses sur toute entrée hostile, ce qui contredirait la défense DoS.

**Le cycle complet des certificats est implémenté.** Formats signés, deux
slots bornés, générations anti-rollback, Astra, planificateur à 80 %,
récupération expirée et campagnes YubiKey sont livrés selon la
[spécification de rotation](ROTATION-CERTIFICATS.md), dont le §12.5 nomme ce
qui reste : deux décisions opérateur et la validation sur les machines cibles,
qui ne se coche pas par une compilation.

**Les effets matériels ne sont pas prouvés en WSL2.** La liste de ce qui exige
les machines cibles est au [§20.2](#202-ce-qui-exige-les-machines-cibles), et
aucune de ses lignes ne se coche par une compilation.

## 22. Correspondance avec le code

Modules concernés par l'achèvement. Cette table décrit la cible, pas l'état
courant détaillé en tête de note.

| Composant | Responsabilité v5 |
| --- | --- |
| [`aether::key_negotiation`](../../crates/aether/src/key_negotiation.rs) | types v5, challenge, engagement HMAC, certificats v2, signatures ML-DSA-87, HKDF |
| [`aether::pq`](../../crates/aether/src/pq.rs) | abstraction ML-KEM-1024, zéroïsation de la clé éphémère |
| [`aether::sig`](../../crates/aether/src/sig.rs) | **inchangé** — ADR-002, artefacts éditeur, Ed25519 + ML-DSA-65 |
| [`aether-key-negotiation`](../../crates/aether-key-negotiation/src/lib.rs) | QUIC sans reprise/0-RTT, trames, flux et délais bornés, phase unique de challenge, fermeture après commit |
| [`heliosd::key_negotiation`](../../crates/heliosd/src/key_negotiation.rs) | machine d'état générationnelle, pose, preuve WireGuard gateway, rollback, point de non-retour, traitement sérialisé du `release`, échéance de PSK, staging et promotion de l'identité v5 |
| [`helios-api`](../../crates/helios-api/src/lib.rs) | `POST /api/key-negotiation/release`, résolution de la VIP source par `require_peer`, borne JSON et transfert au sérialiseur du slot |
| [`orion-core::key_negotiation`](../../crates/orion-core/src/key_negotiation.rs) | challenge, requête, décapsulation, dérivation et confirmation ; construction/signature du `release` sans transport QUIC |
| cycle de vie des certificats | objets signés, deux slots bornés, générations, Astra et récupération de [ROTATION-CERTIFICATS](ROTATION-CERTIFICATS.md) |
| configuration Orion | union explicite `ClassicWireGuard` / `HeliosKeyNegotiation`, migration des profils génériques hérités et refus des changements de variante implicites |
| [`orion-core::backend`](../../crates/orion-core/src/backend/mod.rs) | chemin WireGuard direct pour `classic` sans ouvrir QUIC ; pose client, preuve WireGuard, renouvellement à chaud et `release` HTTP borné avant `down()` pour Helios |
| [`aether::config`](../../crates/aether/src/config.rs) | ports, pairs, secrets runtime, planchers, longueur des PSK statiques, **keep-alive de `WgPeer`** |
| [`helios-wireguard`](../../crates/helios-wireguard/src/lib.rs) | **keep-alive de `PeerConfig`**, dernier handshake brut par pair, `HANDSHAKE_STALE_AFTER_SECS` et récupération à 300 s |
| [`helios-provisioning::admission`](../../crates/helios-provisioning/src/admission.rs) | unicité des empreintes TLS/PQ, refus d'un pair négocié sans keep-alive, plancher `ml_kem` par défaut |
| [`aether::key_negotiation::enrollment`](../../crates/aether/src/key_negotiation/enrollment.rs) | invitation, demande, preuve WireGuard, octets signés et empreintes ; document `.orion` v5 et sa forme JCS |
| [`astra-operator::enrollment`](../../crates/astra-operator/src/enrollment.rs) | registre des invitations à usage unique, verrou par invitation, consommation avant émission, réadmission |
| [`astra-operator::signing::enrollment`](../../crates/astra-operator/src/signing/enrollment.rs) | signature de l'invitation, acceptation de la demande et émission des feuilles, signature du document après contrôle des feuilles émises |
| Orion, « Astra › Enrôlement » (l'ancien `astra-signer enroll` est retiré au lot 7 de F14) | gestes `invite`, `accept`, `sign-document` sous credential matériel ; `list` et `revoke` sans credential, car ils ne font que restreindre |
| `orion_core::enrollment_draft` (l'ancien `helios enroll document` est retiré au lot 7 de F14) | brouillon public du document : matériel gateway, bloc de confiance, contrôle des feuilles contre la demande |
| [`orion-core::enrollment`](../../crates/orion-core/src/enrollment.rs) | prévisualisation de l'invitation, confirmation de l'empreinte, génération et scellement de la demande en attente, vérification et complétion du document signé |

`AGENTS.md` décrit l'implémentation v5 effectivement servie et nomme les écarts
encore ouverts.
