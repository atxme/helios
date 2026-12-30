# Fuzzing Helios et Orion

Le workflow [Fuzzing planifié](../.github/workflows/fuzz.yml) exécute deux
campagnes guidées par la couverture. libFuzzer et AddressSanitizer exercent
le Rust. Jazzer.js instrumente des modules TypeScript de production de chaque
interface. Les cibles travaillent sur des données synthétiques, en mémoire.

| Couche | Cible | Propriété exercée |
| --- | --- | --- |
| API Helios | `gateway_api` | Le routeur Axum refuse une mutation non authentifiée. Le corps JSON des requêtes administratives autorisées est joué sur deux routes (`/api/split-tunnel`, `/api/gateway/wireguard-key`) : jamais de 5xx, une réponse 2xx émet exactement une commande du type attendu, une réponse 4xx n’en émet aucune. Une requête refusée laisse les canaux privilégiés intacts. Le test unitaire `every_admin_mutation_requires_an_admin_peer_a_known_source_and_a_matching_origin` (`crates/helios-api/src/security_tests.rs`) exerce la barrière commune `require_admin` à travers quatre routes représentatives ; les autres routes administratives partagent cette couche mais ne sont pas toutes énumérées. |
| Configuration et pare-feu | `gateway_config` | Les octets bruts testent le parseur TOML et un générateur construit aussi des configurations valides qui atteignent systématiquement le rendu des règles. Une politique fail-closed garde le rejet par défaut, le NAT reste fermé hors de l’état `Up`, et hors de `Up` aucune règle de transit n’accepte le trafic entrant par l’interface du tunnel (premier invariant de la section [Gateway and data plane](../AGENTS.md#gateway-and-data-plane) d’AGENTS.md). L’adoption d’un hot reload conserve identité, PSK et plancher anti-downgrade. |
| Négociation v5 | `negotiation_messages`, `negotiation_material` | Les types JSON réellement reçus par les deux pairs supportent un aller-retour à l’intérieur de la limite applicative. Des requêtes structurées valides atteignent aussi la préparation `static_psk` et ML-KEM, tandis que leurs variantes invalides sont refusées. Le délai de confirmation est tiré dans les bornes du protocole, de 1 à 45 s. |
| Enrôlement | `enrollment_files` | Le premier octet choisit le format (invitation, demande ou export `heliosd`), suivi de seize octets d’horloge puis du texte, lu comme UTF-8. Aucun décodage ne panique, et un aller-retour `encode` puis `decode` redonne un objet égal, avec empreinte et octets signés stables. Contre l’invitation fixe, une demande ne vérifie que si elle égale la demande de référence ; les refus de liaison (identifiant, empreinte), de fenêtre, de signature et de CSR sont tous atteints. Les bords de fenêtre de l’invitation sont contrôlés, et une invitation ne vérifie sous une CA que si elle égale l’invitation fixe. Un BOM UTF-8 en tête ne change ni le résultat ni l’objet. Le JSON imbriqué à 10 000 niveaux dans `trust` est refusé sans débordement de pile (RUSTSEC-2026-0650). |
| Code d’appareil | `enrolment_code` | Une suite d’opérations est jouée sur la porte (ADR-011) avec un dépôt, des demandes et un document authentiques, jetons intacts ou altérés et horloge croissante. Un dépôt altéré n’ouvre rien ; sans le jeton, rien n’est gardé ni lu ; la porte ne garde jamais plus de quatre demandes et ne rend que le document déposé ; une demande dont un champ change ne vérifie plus son MAC. Un code saisi puis relu donne les mêmes valeurs dérivées, et des octets bruts n’ouvrent aucun code. |
| Guichet d’enrôlement | `enrolment_door`, `enrolment_admission` | L’aiguillage du guichet (ADR-010) ne passe à la gateway que ce qui se décode, une fois, et répond le même refus sinon. Une admission n’est acceptée que si elle égale l’admission signée et dans sa fenêtre ; un octet brut n’en forge aucune ; un export n’est rendu que s’il est celui que la gateway a signé pour cette admission. |
| Canal Astra–Helios | `astra_channel` | Le routeur privé du veth est joué avec un handler enregistreur qui répond soit par un succès, soit par l’un des sept refus de `TrustUpdateRefusal`. Un corps POST illisible pour le type de sa route reçoit 400 sans aucun appel au handler ; un corps lisible émet exactement un appel à la méthode attendue, et le statut suit la réponse du handler (204 pour les POST sans contenu, sinon le statut de `InternalRefusal`, le 500 étant le refus interne légitime). Un identifiant d’état qui n’est pas une clé WireGuard reçoit 400 sans appel, une route inconnue 404, une mauvaise méthode 405, et un corps au-delà de `MAX_INTERNAL_BODY_BYTES` 413, toujours sans appel. Une réponse 200 de `peers` se relit en `PeerKeysView`. |
| Astra public | `astra_public` | Le routeur public d’Astra, joignable sans tunnel, est joué sur un état neuf par entrée. Les treize routes et une route inconnue reçoivent un corps brut, un identifiant et une source. Le statut reste dans l’ensemble autorisé de la route, jamais de 500 ; une route inconnue reçoit 404, une mauvaise méthode 405, un identifiant vide en fin de chemin 404, `/v1/campaigns` 501 quel que soit le corps. Une réponse d’un handler à un identifiant ordinaire est la même que celle d’un identifiant inconnu bien formé, sauf un identifiant surdimensionné (400) ; sur les routes qui lisent `Authorization`, cette égalité vaut avec un porteur valide, et sans porteur pour un identifiant que le parseur de la route accepte ; un identifiant tout à zéro est refusé comme un identifiant mal formé. Observation de format seulement, non tenue pour une fuite : un identifiant mal formé reçoit 403 avant que le porteur soit lu, un identifiant accepté par le parseur sans porteur reçoit 400 ; l’existence d’une opération n’est jamais observable. Les défis répondent 200 et se relisent en `ChallengeResponse` ; un 200 de `status/query` est un échec, et le mode défi vivant s’arrête à la vérification d’empreinte, sans atteindre ML-DSA. Les cinq routes à corps profond (récupération : ouverture, autorisation, octroi, validation ; résultat de signature) atteignent leur handler depuis des graines de types valides et s’y arrêtent à 403. Une fois le budget de la source épuisé, les routes qui le consomment répondent 429, sauf refus de leur extracteur. |
| Astra privé | `astra_private` | Le routeur privé d’Astra, celui que la passerelle appelle depuis le tunnel, est joué sur un état neuf par entrée, avec de courtes séquences de requêtes qui partagent cet état. Les trois routes de renouvellement, les douze routes opérateur et une route inconnue reçoivent un corps brut, un identifiant et des jetons forgés ou vivants. Une séquence « ouvrir, lire l’opération, route à jeton » rend vivants l’identifiant et le jeton : `signer-requests` répond 200 avec un jeton émis par le service, `vaults` répond le coffre de l’état, et `signer-results` est refusé à la vérification du résultat. Un `200` sans le jeton vivant de son propre identifiant est un contournement d’authentification. Un refus produit par un handler porte le corps de son `ServiceError`, et un `403` d’une route par identifiant porte celui de `Refused`. `open` ne répond jamais 200 à une action réservée à la console, et un `500` n’est admis que là où l’absence de canal passerelle le produit : ailleurs c’est un constat, car `campaign.validate` ne doit échouer que sur des invariants que la porte construit elle-même. |
| Porte d’Astra | `astra_door` | La porte de la console, le routeur de la socket Unix d’Astra qui ne sert que `POST /door`, est jouée sur un état neuf par entrée, avec une à trois requêtes qui partagent cet état. Un chemin inconnu reçoit 404 et une mauvaise méthode sur `/door` reçoit 405. Un corps de plus de `MAX_DOOR_BODY_BYTES` reçoit 413 ; un corps dans la limite reçoit 400 si et seulement si `DoorRequest` ne le lit pas, sinon 200 ou 422, jamais 500. Chaque refus porte une phrase `refusal` non vide, et un `vault_copy` reçoit 422 avec la phrase de « cette action ne peut pas être demandée par ce connecteur ». |
| Opérateur et campagne | `operator_campaign` | La chaîne d’acceptation de la campagne du compagnon opérateur, sans HTTP, est jouée sur ce qu’une autorité servirait : vue et réponse brutes, réponse dont la demande signée et la campagne sont greffées par les authentiques, ce qui mène le RP ID, l’origine et le registre de la réponse au-delà de la vérification de signature, jusqu’à la comparaison du RP ID, la vue et la réponse authentiques intactes ou touchées par une des douze mutations, ou un coffre chiffré. Une acceptation reste liée à l’opération, à la campagne, au RP ID et aux jetons de l’autorité honnête, et ne passe jamais après `expires_at`. La réponse authentique est acceptée dans la fenêtre et refusée au-delà ; chaque mutation est refusée quelle que soit l’horloge ; le coffre n’est accepté que si son empreinte est celle que la demande signée nomme, et il est alors rendu à l’identique. Un refus est une erreur, jamais une panique. |
| Clé de sécurité | `security_key` | Une clé de sécurité logicielle, sans clé matérielle, répond à ce qu’une clé FIDO2 renverrait : données d’enrôlement brutes, enrôlement authentique prolongé par la charge, assertion brute, et l’assertion authentique, intacte ou touchée par une des quatorze mutations (RP ID, drapeaux UP et UV, type, origine, défi, remplissage, signature, compteur, membre inconnu, clé COSE de l’autre algorithme, sortie d’extension). Un refus est une erreur, jamais une panique. L’enrôlement brut lit la clé attestée aux décalages de la norme et la retient d’un seul tenant ; l’enrôlement authentique garde la clé sans sa sortie d’extension, et l’enrôlement et le vérificateur s’accordent sur la fin de la clé. Une assertion acceptée porte le hachage du RP ID, UP et UV, le type `webauthn.get`, l’origine attendue et le défi authentique, que `clientDataJSON` soit un objet ou un tableau de ces trois champs, que le vérificateur lit par position ; l’assertion intacte et les mutations 11 et 14 sont acceptées, les autres sont refusées. |
| Approbation de campagne | `campaign_approval` | Les approbations d’une campagne de rotation, celle de l’autorité Astra (deux clés) et celle du consommateur (une clé), sont jouées contre les approbations authentiques de la fixture. Octet 0 : le mode `b0 & 3` ; octet 1 : l’horloge `fixture.now + b1 * 4`, qui franchit `EXPIRES`. Le mode brut décode une approbation et la vérifie ; le mode greffé la réécrit sur la campagne authentique (identifiants de campagne, défi `CHALLENGE` remplacé, assertions et empreintes des clés de la fixture) avant de la vérifier. Le mode mutation touche l’approbation authentique, intacte ou touchée par une des treize mutations, et le mode preuve la preuve client, intacte ou touchée par une des neuf. Une acceptation porte le nombre de signatures requis, des identifiants distincts et actifs du registre, des empreintes exactes, un `clientDataJSON` `webauthn.get` à l’origine attendue et au défi authentique, et n’arrive jamais à l’échéance. Seules l’approbation intacte et les mutations 11, 12 et 13 sont acceptées dans la fenêtre, et seule la preuve intacte ; les autres sont refusées. Un refus est une erreur, jamais une panique. |
| Astra et certificats | `signed_object`, `trust_transaction`, `x509_documents` | Décodage, empreintes canoniques, assemblage des fragments et lecture des certificats DER. |
| État de confiance | `gateway_state_machine` | État JSON éventuel suivi d’opérations et d’horloges arbitraires. Compteur de révocation monotone, révocation terminale, rollback borné. Une base valide garantit que les octets bruts atteignent toujours les transitions. |
| Adressage | `tunnel_addresses` | Canonicalisation des VIP IPv4/IPv6 et refus des IID réservés. |
| Orion natif | `orion_ipc`, `orion_profile` | Limites en octets des Hello, commandes et réponses IPC, terminaison et aller-retour canonique des trames, import JSON et wg-quick. |
| Livraison | `publisher_manifests` | Décodage des manifests signés, vérification des métadonnées et contrôle des enveloppes par le code de l’installateur. |
| Coffres | `vault_container` | Lecture d’en-tête, scellement et ouverture de données bornées avec une clé fictive, refus du changement de domaine. |
| Console web | `gateway-ui` | Seul le statut exact annoncé par l’API apparaît comme IPv6 installé. Les statuts inconnus restent affichables. |
| Interface Orion | `orion-ui` | Le décodeur de fichiers de profil accepte les octets arbitraires et son texte survit à un passage par UTF-8. |

Les graines de référence vivent dans `fuzz/seeds/` et
`fuzz/frontend/seeds/`. Les dictionnaires de tokens protocolaires voisins
orientent les mutations sans rendre les entrées valides par convention. La CI
répartit les cibles Rust en trois jobs parallèles, une cible sur trois de la
liste triée de `cargo fuzz list` chacun. Chaque partie restaure son dernier
corpus synthétique, y ajoute les graines versionnées et enregistre le corpus
enrichi de ses seules cibles sous une nouvelle clé immuable. Le résumé GitHub
donne le verdict et les compteurs libFuzzer avant et après mutation.

## Lancer

Sur GitHub, ouvrir **Actions → Fuzzing planifié** et choisir **rapide**
(30 secondes par cible) ou **approfondie** (300 secondes). La campagne
hebdomadaire joue 180 secondes par cible. Les cibles Rust utilisent nightly
dans un workspace indépendant. Le profil `--dev` accepte le trousseau de
développement et active AddressSanitizer.

Depuis un Linux hors WSL, avec nightly, `cargo-fuzz`, `libclang-dev` et
`libudev-dev` installés :

```sh
cd fuzz
mkdir -p corpus
cp -R seeds/. corpus/
cargo +nightly fuzz run --dev gateway_state_machine -- -max_total_time=180
```

Sous WSL, lancer une seule cible à la fois, depuis `fuzz/`, sous un plafond
de mémoire :

```sh
systemd-run --user --scope -q -p MemoryMax=3G -p MemorySwapMax=512M ../scripts/wsl-cargo +nightly fuzz run --dev gateway_api -- -max_total_time=180 -print_funcs=0 -rss_limit_mb=1024
```

`../scripts/wsl-cargo` applique le
[budget de build du dépôt](../AGENTS.md#validation). `-print_funcs=0` évite
que libFuzzer symbolise chaque nouvelle fonction couverte, ce qui ferait
tourner la campagne à quelques exécutions par minute. `-rss_limit_mb=1024`
remplace la limite par défaut de 2048 Mo par processus, et le plafond du scope
protège la VM : sans lui, des campagnes parallèles peuvent épuiser la mémoire
de WSL.

Pour les deux interfaces, depuis la racine :

```sh
cd fuzz/frontend
npm ci --ignore-scripts --no-audit --no-fund
node build.mjs
staging=$(mktemp -d)
cp -R seeds/. "$staging/"
./node_modules/.bin/jazzer orion-ui.mjs "$staging/orion-ui" --sync --includes /build/ -- -max_total_time=30 -artifact_prefix="$staging/"
```

## Validation sur cible

Les scénarios de fuzzing sont directs et ciblés. La négociation et l’IPC
exercent leurs formats sans socket ni pilote. Les parcours React/Tauri complets,
les transactions du daemon sur un tunnel réel, WireGuard-NT, Netlink, le TPM
physique et les cérémonies avec une clé matérielle relèvent des campagnes
[d’intégration et sur cible](../docs/testing/TESTING.md). Les essais
déterministes du cycle de vie et de la livraison vérifient les signatures
valides avec leurs fixtures dédiées.
