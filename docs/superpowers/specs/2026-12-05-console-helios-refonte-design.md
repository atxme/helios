# Conception : refonte de la console web Helios

Date : 5 décembre 2026. Périmètre : `web/` (console de la gateway) et, pour le
lot 2, les données que `helios-api` lui sert.

Maquette de référence, validée par l'utilisateur :
[`assets/2026-12-05-console-vue-ensemble.html`](assets/2026-12-05-console-vue-ensemble.html)
(variante **D3**, ouvrir dans un navigateur).

## 1. Intention

La console date : son thème remonte au 4 août 2026, et les informations
qu'elle affiche n'ont pas suivi la gateway (F1 rotation PSK, F4 retrait de
`classic`, F7 DNS tunnelé, F14 Astra, D1/F5 TPM). L'utilisateur veut, en
arrivant, **un résumé de la gateway**, puis **le détail dans des sous-menus**,
dans une page web plein écran, rapide et fluide, avec des libellés
professionnels et techniques.

## 2. Objectifs, non-objectifs, anti-objectifs

**Objectifs**

- Une page d'accueil « Vue d'ensemble » selon la maquette : liste de contrôles à
  gauche, débit et pairs connectés à droite.
- Une navigation en six rubriques, chaque contrôle de l'accueil menant à la
  sienne.
- Un thème neuf : menu sombre, contenu blanc avec un en-tête teinté indigo très
  léger (D3), mode sombre conservé.
- RX et TX en deux couleurs distinctes partout.
- Des informations à jour, et les données manquantes exposées par l'API.
- Une console perçue comme rapide et fluide.

**Non-objectifs**

- Changer de framework : **React et MUI sont conservés** (décision de
  l'utilisateur).
- Ajouter des actions d'administration nouvelles : les gestes existants
  (admission, révocation, mise à jour, cérémonies de certificats, tunnel)
  sont déplacés, pas redéfinis.
- Toucher Orion.

**Anti-objectifs** (échec même si « ça marche »)

- Libellés familiers ou marketing (« tout va bien », « nominal » en titre de
  page, phrases d'ambiance). Le registre est celui d'un outil d'exploitation.
- Un fond gris uni, un motif ou un effet décoratif (grille, halo, verre
  dépoli) : trois essais rejetés pendant la conception.
- Une valeur affichée que la gateway ne sait pas : une donnée absente se dit
  « indisponible », jamais un zéro ou un vert par défaut.
- Plus de réveils de la gateway pour une console fermée (voir
  `docs/architecture/ECOCONCEPTION.md`, lignes `HealthPanel` et `useHelios`).

## 3. Contraintes

- Stack : React 19, MUI 9, Vite 8, TypeScript 7, Vitest. Polices auto-hébergées
  (`@fontsource-variable`), aucune ressource externe.
- La console est embarquée par `helios-api` et servie par `heliosd` ; elle ne
  parle qu'aux routes `/api/*` et `/ws` existantes, plus celles du lot 2.
- Langue : français. Couleurs d'état : sens dans `state.ts`, pigment dans
  `theme.ts` (règle actuelle conservée). Orange `#F97316` réservé au logo.
- Pas de nouveau workflow CI ; tests unitaires `npm run test:unit` et build
  `npm run build` verts avant fusion.

## 4. Approches considérées

1. **Refonte dans la stack actuelle, en deux lots — retenue.** Lot 1 interface,
   lot 2 données. Garde les composants et tests existants (≈ 6 900 lignes),
   chaque lot livrable seul.
2. Réécriture sur une autre base (Tailwind/shadcn) : écartée, gain invisible à
   l'écran et perte des composants testés.
3. Abandon de MUI pour du CSS simple, pour le poids du paquet (597 Ko, 185 Ko
   compressés) : **proposée puis refusée par l'utilisateur**. La fluidité se
   gagne autrement (§7).
4. Interface seule sans API : écartée, la moitié des contrôles de l'accueil
   resteraient vides.

## 5. Ce qui a été décidé

### 5.1 Navigation

Menu fixe à gauche, fond `#0f172a`, entrée active sur `#1e293b` avec un liseré
gauche indigo (`#818cf8`), logo soleil en tête, pied de menu : hôte, version,
identifiant de domaine (tronqué, police mono). Un compteur d'avertissements
s'affiche sur la rubrique concernée.

| Rubrique | Contenu |
| --- | --- |
| **Vue d'ensemble** | page d'accueil (§5.3) |
| **Pairs** | vue `Clients` actuelle (admission, révocation), plus colonnes PSK |
| **Négociation PQ** | slots PSK par pair, générations, rotations, planchers, port |
| **PKI & confiance** | `CertificateDomainPanel`, `GatewayIdentityActions`, `TrustPanel`, refus de trust update, canal Astra |
| **Réseau & filtrage** | kill-switch, règles nftables, portail captif, split tunnel, IPv6, DNS client, MTU |
| **Système** | santé et TPM (`HealthPanel`), mise à jour (`UpdatePanel`), version, journal (`EventLog`) |

Les contrôles du tunnel (`TunnelControls`) restent dans l'en-tête.

### 5.2 Thème

- Contenu sur blanc, `main` porte un dégradé vertical `#eef2ff` → `#f5f7ff`
  (120 px) → `#ffffff` (260 px). Cartes blanches, bordure `#e6e8f2`, ombre
  `0 1px 2px rgba(30,27,75,.05)`, rayon 12 px.
- Mode sombre : contenu `#0b1120`, dégradé `#1e1b4b` → `#0b1120` sur 260 px,
  menu `#060a14`.
- Familles de couleur inchangées : action indigo, crypto violet, états
  émeraude / ambre / rouge.
- **RX** `#0ea5e9` (sombre `#38bdf8`), **TX** `#f43f5e` (sombre `#fb7185`) :
  légendes, courbes, valeurs instantanées, colonnes des tableaux.
- Polices : Space Grotesk (texte), JetBrains Mono (adresses, clés, valeurs
  numériques).

### 5.3 Vue d'ensemble

Deux colonnes (≈ 0,9 / 1,6), pleine largeur, sans largeur maximale.

**Colonne gauche — état.** Un verdict en tête (« Opérationnel », « Opérationnel
· N avertissements », « Dégradé », « Arrêté »), avec l'heure du dernier
contrôle. Puis une ligne par contrôle : voyant, libellé, détail technique,
valeur, chevron vers la rubrique.

| Contrôle | Détail | Valeur | Source |
| --- | --- | --- | --- |
| Tunnel | `helios0 · UDP <port>` | `Up · <durée>` | `/api/status` |
| Filtrage | `nftables inet helios · politique Drop` | `<n> règles` | `/api/firewall/rules` |
| Négociation PQ | PSK actifs / pairs connectés | `<a> / <c> ML-KEM` | `/api/status` (`post_quantum`) |
| Rotation PSK | 24 h glissantes | `<ok> OK · <échecs> échec(s)` | lot 2 |
| Trust update | dernier refus (pair, classe, heure) | `<n> refus` | lot 2 |
| Certificats | TLS + PQ gateway · CA-PQ | `Exp. <j> j` | `/api/certificates` |
| Canal Astra | mTLS `<adresse>` | `Joignable` / `Injoignable` | lot 2 |
| TPM | décision de descellement | libellé de décision | `/api/health` |
| DNS client | résolveur poussé aux pairs | adresse | `GET /api/network` (`client_dns`) |
| MTU | dérivée du WAN `<iface>` (`<mtu>`) | MTU du tunnel | événement `mtu_discovered` / lot 2 |

Un contrôle dont la donnée manque affiche un voyant gris et « Indisponible ».

**Colonne droite.** Carte « Débit · 24 h » : RX et TX instantanés, cumul
24 h, courbe des deux sens. Carte « Pairs connectés · c / n » : pair, VIP,
mode, PSK (génération · âge), RX / TX, âge du handshake ; lien « Tous les
pairs ».

### 5.4 Libellés

Registre technique et sobre, comme la maquette : « Vue d'ensemble », « Pairs »,
« Handshake », « VIP », « RX / TX », « Exp. 287 j », « 99 règles »,
« WebSocket connecté ». Les textes périmés sont corrigés : plus de
« négociation classique » ni de « PSK qui ne tourne jamais » (F4, F1) ; les
textes TPM suivent D1/F5.

### 5.5 Lot 2 : données exposées par `helios-api`

| Donnée | Forme proposée |
| --- | --- |
| PSK par pair | `generation`, âge depuis le commit, part de vie consommée (temps et volume) dans `PeerSummary` |
| Bilan des rotations | compteurs en mémoire sur 24 h glissantes : réussites, rollbacks, délais dépassés |
| Refus de trust update | anneau borné des derniers refus : pair, classe, horodatage |
| Canal Astra | état du canal privé (configuré, dernier échange réussi, dernière erreur) |
| MTU | MTU du WAN et du tunnel dans `/api/status` |
| Historique du débit | agrégat gateway RX/TX échantillonné à la minute, 24 h (1 440 points) |

Ces données sont en mémoire et repartent de zéro au redémarrage du démon ;
l'interface le dit (« depuis le démarrage » quand la fenêtre est plus courte
que 24 h).

## 6. Découpage

- **Lot 1 — interface.** Thème D3, menu, six rubriques, Vue d'ensemble avec les
  données déjà disponibles (les lignes du lot 2 en « Indisponible »),
  composants existants déplacés, textes corrigés, RX/TX.
- **Lot 2 — données.** Routes et champs du §5.5 côté `helios-api` et
  `heliosd`, puis branchement dans la console.

## 7. Rapidité et fluidité (MUI conservé)

- Chaque rubrique chargée à la demande (`React.lazy` et `Suspense`), la Vue
  d'ensemble dans le paquet initial.
- Découpage du paquet : MUI et React dans un morceau `vendor` mis en cache.
- Mises à jour du WebSocket regroupées par image (`requestAnimationFrame`),
  lignes de tableau mémoïsées par clé publique.
- Sondages et rendus suspendus quand l'onglet est caché (`visibilitychange`),
  conformément à `ECOCONCEPTION.md`.
- Courbes en SVG léger, sans bibliothèque de graphiques.
- Transitions en CSS seulement, courtes, sur l'opacité et la transformation.

Cible : premier affichage utile sous 1 s sur la gateway en réseau local, aucune
image perdue au défilement de la liste des pairs.

## 8. Laissé au constructeur

- Le découpage exact des composants et des fichiers de la Vue d'ensemble.
- Le nom des champs JSON du lot 2, dans le style de l'API existante.
- Les icônes du menu (`lucide-react`, déjà présent) si elles servent la lecture.
- Le seuil d'avertissement de chaque contrôle, à défaut de règle existante dans
  `state.ts` ; à documenter dans le plan.

## 9. Arbitrages pris à la relecture (choix du concepteur)

Relevés par la relecture « constructeur » ; tranchés ici, à contester au besoin.

- **Pair connecté** : âge du dernier handshake inférieur à
  `handshake_stale_after_seconds`, déjà servi par `/api/status`. Même critère
  pour « c / n » et pour « PSK actifs / pairs connectés ».
- **Lot 1, Négociation PQ** : compte des pairs connectés dont `post_quantum` est
  vrai. La génération et l'âge du PSK n'existent qu'au lot 2 ; d'ici là les
  colonnes PSK affichent « — » avec une info-bulle « disponible avec la
  télémétrie PSK ».
- **Lot 1, débit** : courbe construite côté navigateur à partir des événements
  `telemetry` du WebSocket, intitulée « Débit · depuis l'ouverture » ; pas de
  cumul. Le lot 2 la remplace par l'historique 24 h de la gateway.
- **DNS client** : lu dans `GET /api/network` (la route `client_dns` n'est
  servie qu'aux pairs, dans le tunnel).
- **Navigation** : routes par fragment d'URL (`#/pairs`, `#/pq`, `#/pki`,
  `#/reseau`, `#/systeme`) pour que le lien direct et le bouton retour
  fonctionnent sans changer le service statique ; une rubrique = un module
  chargé à la demande. `navigation.ts` garde la table des rubriques.
- **Répartition de `Security`** : kill-switch vers « Réseau & filtrage » ;
  `CertificateDomainPanel` et `TrustPanel` vers « PKI & confiance ».
  « Négociation PQ » est une vue nouvelle, alimentée au lot 1 par `/api/status`
  (mode, plancher `minimum_key_negotiation_mode`, port de négociation) et
  `GET /api/key-negotiation`.
- **Verdict** : « Arrêté » si le tunnel est arrêté ; « Dégradé » si un contrôle
  est rouge ; « Opérationnel · N avertissements » pour N contrôles ambre ;
  sinon « Opérationnel ». Un contrôle **indisponible est neutre** (gris) et ne
  compte pas comme avertissement.
- **Lot 2, exposition** : les nouvelles données passent par les routes de
  lecture de la console, comme `/api/status` et `/api/trust` aujourd'hui ;
  aucune n'est servie aux pairs. Leur remise à zéro au redémarrage du démon
  (mise à jour comprise) est acceptée et affichée (« depuis le démarrage »).
