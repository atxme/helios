# Refonte de la console Helios, lot 1 (interface) — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Donner à la console web le nouveau visage validé — menu sombre, page blanche à en-tête teinté, six rubriques, page « Vue d'ensemble » — avec les données que l'API sert déjà.

**Architecture:** On garde React 19 + MUI 9. Le thème gagne des jetons (menu, RX/TX, voile de page). La navigation passe par le fragment d'URL. Un modèle pur (`overview/checks.ts`) calcule les contrôles et le verdict ; la Vue d'ensemble l'affiche. Les rubriques autres que l'accueil sont chargées à la demande.

**Tech Stack:** React 19, MUI 9, Vite 8, TypeScript 7, Vitest 5 + Testing Library (jsdom), lucide-react.

**Spec:** `docs/superpowers/specs/2026-12-05-console-helios-refonte-design.md` (maquette : `docs/superpowers/specs/assets/2026-12-05-console-vue-ensemble.html`, variante D3).

## Global Constraints

- Tout se passe dans `web/` ; commandes lancées depuis `web/`. Avant la tâche 1 : `npm ci` (Node ≥ 26).
- Vérification de chaque tâche : `npm run test:unit` vert ; en fin de tâche 9, `npm run build` vert.
- React et MUI sont conservés ; aucune nouvelle dépendance npm.
- Textes en français, registre technique (« Vue d'ensemble », « Pairs », « Handshake », « VIP », « RX / TX »). Pas de phrase d'ambiance.
- Une donnée absente s'affiche « Indisponible » (contrôles) ou « — » (cellules), jamais un zéro ni un vert par défaut.
- Couleurs : sens dans `state.ts`, pigment dans `theme.ts`. Orange `#F97316` (`SUN`) réservé au logo.
- RX `#0EA5E9` (sombre `#38BDF8`), TX `#F43F5E` (sombre `#FB7185`), partout où RX/TX apparaissent.
- Aucun sondage ni rendu quand l'onglet est caché (`docs/architecture/ECOCONCEPTION.md`).
- Commits : messages en anglais au format du dépôt (`feat(web): …`), terminés par `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Rulings pris à la planification

- **Certificats au lot 1** : l'API ne sert pas l'échéance de la gateway. Le contrôle affiche l'époque d'identité ; « Exp. N j » arrive au lot 2 (`gateway_tls_not_after` / `gateway_pq_not_after` à exposer).
- **MTU au lot 1** : tunnel = `mss_clamp + 40` (inverse de `aether::mtu::mss_ipv4`).
- **RX/TX par pair au lot 1** : volumes cumulés (`rx_bytes` / `tx_bytes`), pas de débit par pair.
- **Textes TPM inchangés** : les six décisions de `helios-tpm` (`disabled`, `bypassed`, `unsealed`, `provisioned`, `resealed`, `window_resealed`) sont celles que `HealthPanel` décrit déjà.
- **Débit** : jusqu'à 3 600 échantillons gardés côté navigateur ; titre « Débit · depuis l'ouverture » tant que la fenêtre n'est pas pleine, puis « Débit · dernière heure ».

## Review Focus

1. **Démon pas encore joint** (`status === null`) : chaque rubrique s'affiche, le verdict dit « En attente du démon », aucune exception. → test tâche 3 et tâche 7.
2. **`/api/certificates` absent (404 → `null`)** : le contrôle Certificats est « Indisponible », la rubrique PKI ne plante pas. → test tâche 3 et tâche 9.
3. **Service de négociation désactivé (`/api/key-negotiation` 404)** : la rubrique Négociation PQ affiche « Service de négociation désactivé ». → test tâche 8.
4. **Fragment inconnu (`#/foo`) ou vide** : on arrive sur la Vue d'ensemble. → test tâche 2.
5. **Rafale de télémétrie / onglet caché** : la série reste bornée à 3 600 et finit sur le dernier échantillon reçu. → test tâche 5.
6. **Pair sans handshake ni compteurs** (`null`) : cellules « — », jamais « 0 o » ni « il y a 0 s ». → test tâche 7.

---

### Task 1: Thème D3 et jetons

**Files:**
- Modify: `web/src/theme.ts`
- Test: `web/src/theme.test.ts`

**Interfaces:**
- Produces: `SIDEBAR_WIDTH = 220` (remplace `RAIL_WIDTH`, à supprimer à la tâche 6) ; `CARD_RADIUS = 12` ; palette étendue `palette.traffic: { rx: string; tx: string }`, `palette.nav: { background; hover; active; accent; text; textActive; divider; footer }` (toutes `string`), `palette.pageWash: string` (dégradé CSS).

- [ ] **Step 1: Write the failing test** dans `theme.test.ts` :

```ts
it('carries the D3 page, the dark menu and the two traffic colours', () => {
  const light = heliosTheme.colorSchemes.light!.palette
  const dark = heliosTheme.colorSchemes.dark!.palette
  expect(light.traffic).toEqual({ rx: '#0EA5E9', tx: '#F43F5E' })
  expect(dark.traffic).toEqual({ rx: '#38BDF8', tx: '#FB7185' })
  expect(light.nav.background).toBe('#0F172A')
  expect(dark.nav.background).toBe('#060A14')
  expect(light.nav.accent).toBe('#818CF8')
  expect(light.background.default).toBe('#FFFFFF')
  expect(dark.background.default).toBe('#0B1120')
  expect(light.pageWash).toBe('linear-gradient(180deg, #EEF2FF 0, #F5F7FF 120px, #FFFFFF 260px)')
  expect(dark.pageWash).toBe('linear-gradient(180deg, #1E1B4B 0, #0B1120 260px)')
  expect(SIDEBAR_WIDTH).toBe(220)
  expect(CARD_RADIUS).toBe(12)
})
```

- [ ] **Step 2: Run** `npx vitest run src/theme.test.ts` — Expected: FAIL (`traffic` undefined).
- [ ] **Step 3: Implement** in `theme.ts`: déclarer `traffic`, `nav`, `pageWash` dans `Palette`/`PaletteOptions` ; valeurs claires `nav = { background:'#0F172A', hover:'#1E293B', active:'#1E293B', accent:'#818CF8', text:'#94A3B8', textActive:'#FFFFFF', divider:'#1E293B', footer:'#64748B' }`, sombres identiques sauf `background:'#060A14'` ; `background.default` clair `#FFFFFF`, sombre `#0B1120` ; `divider` clair `#E6E8F2` ; `cardShadow` clair `0 1px 2px rgba(30, 27, 75, 0.05)`. Mettre à jour le commentaire d'en-tête : direction D3 (menu sombre, page blanche, voile indigo en tête), et les trois essais rejetés de décembre (grille de points, halo, fond gris).
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS (les tests existants du thème restent verts).
- [ ] **Step 5: Commit** `feat(web): D3 theme tokens, dark menu and RX/TX colours`.

### Task 2: Six rubriques et navigation par fragment

**Files:**
- Modify: `web/src/navigation.ts`, `web/src/App.tsx`
- Create: `web/src/hooks/useHashNav.ts`
- Test: `web/src/navigation.test.ts`, `web/src/hooks/useHashNav.test.ts`

**Interfaces:**
- Produces: `type NavId = 'overview' | 'peers' | 'pq' | 'pki' | 'network' | 'system'` ; `NAV_ITEMS: NavItem[]` (dans cet ordre) ; `navFromHash(hash: string): NavId` ; `hashFor(id: NavId): string` ; `useHashNav(): [NavId, (id: NavId) => void]`.

Table exacte (`label` = libellé du menu et titre de page) :

| id | label | hash | icône lucide |
| --- | --- | --- | --- |
| overview | Vue d'ensemble | `#/` | `Gauge` |
| peers | Pairs | `#/pairs` | `Users` |
| pq | Négociation PQ | `#/pq` | `KeyRound` |
| pki | PKI & confiance | `#/pki` | `ShieldCheck` |
| network | Réseau & filtrage | `#/reseau` | `Network` |
| system | Système | `#/systeme` | `Server` |

- [ ] **Step 1: Write the failing tests** :

```ts
it('maps every section to its fragment and back', () => {
  for (const item of NAV_ITEMS) expect(navFromHash(hashFor(item.id))).toBe(item.id)
  expect(NAV_ITEMS.map(i => i.label)).toEqual(['Vue d’ensemble', 'Pairs', 'Négociation PQ', 'PKI & confiance', 'Réseau & filtrage', 'Système'])
})
it('lands on the overview for an empty or unknown fragment', () => {
  expect(navFromHash('')).toBe('overview')
  expect(navFromHash('#/foo')).toBe('overview')
})
```

(`useHashNav.test.ts`, jsdom) : `window.location.hash = '#/pki'` puis `renderHook(useHashNav)` → `'pki'` ; appeler le setter avec `'peers'` → `window.location.hash === '#/pairs'` et la valeur devient `'peers'` ; déclencher `hashchange` après `window.location.hash = '#/systeme'` → `'system'`.

- [ ] **Step 2: Run** `npx vitest run src/navigation.test.ts src/hooks/useHashNav.test.ts` — Expected: FAIL.
- [ ] **Step 3: Implement** `navigation.ts` (table ci-dessus ; `navItem()` conservé) et `useHashNav` (écoute `hashchange`, le setter écrit `window.location.hash`). Dans `App.tsx`, remplacer `useState<NavId>` par `useHashNav()` et brancher provisoirement les vues existantes : `peers→ClientsView`, `pq→SecurityView`, `pki→SecurityView`, `network→SystemView`, `system→SystemView`. Ajuster `AppShell`/tests existants qui listaient les quatre anciennes destinations.
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): six sections addressed by URL fragment`.

### Task 3: Modèle des contrôles et du verdict

**Files:**
- Create: `web/src/overview/checks.ts`
- Test: `web/src/overview/checks.test.ts`

**Interfaces:**
- Consumes: `NavId` (tâche 2) ; types `Status`, `PeerSummary`, `FirewallRules`, `CertificateDomain`, `Health` ; `NetworkConfigView` (tâche 4 — déclarer ce type ici dans `types.ts` : `{ wan_ifaces: string[]; wg_iface: string; wg_listen_port: number; allow_client_internet: boolean; client_dns: string[] | null }`) ; `formatDuration` de `format.ts`.
- Produces:
  - `type CheckTone = 'ok' | 'warn' | 'bad' | 'pq' | 'unknown'`
  - `interface Check { id: CheckId; label: string; detail: string; value: string; tone: CheckTone; target: NavId }`
  - `type CheckId = 'tunnel' | 'filtering' | 'pq' | 'rotation' | 'trust' | 'certificates' | 'astra' | 'tpm' | 'dns' | 'mtu'`
  - `interface CheckInput { status: Status | null; tunnelUpSeconds: number | null; firewall: FirewallRules | null; domain: CertificateDomain | null; health: Health | null; network: NetworkConfigView | null }`
  - `buildChecks(input: CheckInput): Check[]` (dix contrôles, dans l'ordre de `CheckId`)
  - `verdict(status: Status | null, checks: Check[]): { label: string; tone: CheckTone }`
  - `warningsBySection(checks: Check[]): Partial<Record<NavId, number>>` (compte `warn` + `bad`)
  - `isConnected(peer: PeerSummary, staleAfterSeconds: number): boolean` (`age !== null && age < staleAfterSeconds`)
  - `countRules(text: string): number`

Règles exactes (`value`, `tone`, `detail`, `target`) :

| id | label | cas → value / tone | detail | target |
| --- | --- | --- | --- | --- |
| tunnel | Tunnel | `up` → `Up · <formatDuration>` (ou `Up` si durée nulle) / ok ; `connecting` → `Connexion` / warn ; `captive_portal` → `Portail captif` / warn ; `failed` → `Échec` / bad ; `down` → `Arrêté` / bad | `<wg_iface> · UDP <wg_listen_port ou —>` | network |
| filtering | Filtrage | `dry_run` → `Dry-run` / warn ; sinon `<n> règles` / ok | `nftables · politique <default_verdict>` | network |
| pq | Négociation PQ | aucun pair connecté → `Aucun pair connecté` / unknown ; tous `post_quantum` → `<a> / <c> ML-KEM` / pq ; sinon même valeur / warn | `PSK actifs / pairs connectés` | pq |
| rotation | Rotation PSK | toujours `Indisponible` / unknown | `24 h glissantes` | pq |
| trust | Trust update | toujours `Indisponible` / unknown | `Refus de mise à jour de confiance` | pki |
| certificates | Certificats | `gateway_revoked` → `Révoquée` / bad ; `gateway_transition_pending` ou `ca_transition_pending` → `Transition en cours` / warn ; sinon `Époque <gateway_identity_epoch>` / ok | `Identité TLS + PQ de la gateway` | pki |
| astra | Canal Astra | toujours `Indisponible` / unknown | `astra_authority_url` du domaine, sinon `Autorité Astra` | pki |
| tpm | TPM | `unsealed` → `Descellé` / ok ; `window_resealed` → `Fenêtre de mise à jour` / ok ; `provisioned` → `Premier démarrage` / warn ; `bypassed` → `Contourné` / warn ; `resealed` → `Rescellé` / bad ; `disabled` → `Désactivé` / unknown | `Décision de démarrage` | system |
| dns | DNS client | `!allow_client_internet` → `Aucun (pas d'accès Internet)` / ok ; `client_dns === null` → `86.54.11.100, 86.54.11.200` / ok avec detail `Défaut DNS4EU poussé aux pairs` ; sinon adresses jointes par `, ` / ok | `Résolveur poussé aux pairs` | network |
| mtu | MTU | `mss_clamp` présent → `<mss_clamp + 40>` / ok | `MSS <mss_clamp>` | network |

Toute source `null` (statut, règles, domaine, santé ou `tpm`, réseau, `mss_clamp`) → `value: 'Indisponible'`, `tone: 'unknown'`, `detail` de la colonne.

Verdict : `status === null` → `En attente du démon` / unknown ; `state === 'down'` → `Arrêté` / bad ; un contrôle `bad` → `Dégradé` / bad ; N contrôles `warn` → `Opérationnel · N avertissement(s)` / warn (pluriel dès 2) ; sinon `Opérationnel` / ok. `unknown` est neutre.

`countRules` : lignes non vides, hors commentaires `#`, hors lignes finissant par `{`, égales à `}`, ou commençant par `type ` / `policy `.

- [ ] **Step 1: Write the failing tests** — au minimum :

```ts
it('waits for the daemon before judging anything', () => {
  const checks = buildChecks({ status: null, tunnelUpSeconds: null, firewall: null, domain: null, health: null, network: null })
  expect(checks.map(c => c.id)).toEqual(['tunnel','filtering','pq','rotation','trust','certificates','astra','tpm','dns','mtu'])
  expect(checks.every(c => c.value === 'Indisponible' && c.tone === 'unknown')).toBe(true)
  expect(verdict(null, checks)).toEqual({ label: 'En attente du démon', tone: 'unknown' })
})
it('counts amber checks and leaves unavailable ones neutral', () => { /* statut up, domaine en transition, tpm provisioned → 'Opérationnel · 2 avertissements' / warn */ })
it('reports a revoked gateway as degraded', () => { /* gateway_revoked → verdict 'Dégradé' */ })
it('says Arrêté when the tunnel is down', () => { /* state 'down' */ })
it('counts PQ only among connected peers', () => { /* 3 pairs dont 1 périmé, 2 connectés PQ → '2 / 2 ML-KEM' / pq ; un connecté non PQ → warn */ })
it('derives the tunnel MTU from the clamp', () => { /* mss_clamp 1380 → value '1420', detail 'MSS 1380' */ })
it('falls back to the DNS4EU default', () => { /* client_dns null → '86.54.11.100, 86.54.11.200' */ })
it('counts rules and nothing else', () => {
  expect(countRules('table inet helios {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iif lo accept\n    # ssh\n    tcp dport 22 accept\n  }\n}\n')).toBe(2)
})
it('groups warnings by section', () => { /* certificats warn + tpm bad → { pki: 1, system: 1 } */ })
```

- [ ] **Step 2: Run** `npx vitest run src/overview/checks.test.ts` — Expected: FAIL.
- [ ] **Step 3: Implement** `checks.ts` selon le tableau.
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): overview checks and verdict model`.

### Task 4: Faits de la gateway (lecture périodique, suspendue hors écran)

**Files:**
- Modify: `web/src/api.ts`, `web/src/types.ts`
- Create: `web/src/hooks/useGatewayFacts.ts`
- Test: `web/src/hooks/useGatewayFacts.test.ts`, `web/src/api.test.ts`

**Interfaces:**
- Consumes: `fetchFirewallRules`, `fetchCertificateDomain`, `fetchHealth` existants ; `NetworkConfigView` (tâche 3).
- Produces: `fetchNetwork(): Promise<NetworkConfigView>` (`GET /api/network`) ; `interface KeyNegotiationView { port: number | null; server_name: string; pq_certificate_sha256: string; wireguard_public_key: string }` ; `fetchKeyNegotiation(): Promise<KeyNegotiationView | null>` (`null` sur 404) ; `interface GatewayFacts { firewall: FirewallRules | null; domain: CertificateDomain | null; health: Health | null; network: NetworkConfigView | null }` ; `useGatewayFacts(): GatewayFacts` ; constante `FACTS_REFRESH_MS = 30_000`.

- [ ] **Step 1: Write the failing tests** (jsdom, `vi.useFakeTimers()`, modules `../api` mockés) :
  - au montage, les quatre lectures partent une fois ; un rejet ne met à `null` que son champ ;
  - après `FACTS_REFRESH_MS`, nouvelle lecture si `document.visibilityState === 'visible'` ; aucune si `'hidden'` ;
  - un `visibilitychange` vers `visible` relit immédiatement ;
  - au démontage, plus aucune lecture après avance du temps ;
  - `api.test.ts` : `fetchKeyNegotiation` rend `null` sur une réponse 404 et l'objet sur 200.
- [ ] **Step 2: Run** `npx vitest run src/hooks/useGatewayFacts.test.ts src/api.test.ts` — Expected: FAIL.
- [ ] **Step 3: Implement** (`Promise.allSettled`, intervalle unique, écoute de `visibilitychange`).
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): read gateway facts on a visible-only cadence`.

### Task 5: Télémétrie bornée et regroupée par image

**Files:**
- Modify: `web/src/hooks/useHelios.ts`
- Test: `web/src/hooks/useHelios.test.ts`

**Interfaces:**
- Produces: `MAX_TELEMETRY = 3600` exporté ; `useHelios().telemetry: TelemetrySample[]` inchangé dans sa forme.

- [ ] **Step 1: Write the failing test** : envoyer 4 000 événements `telemetry` sur le faux WebSocket (dont `rx_bps` = index), avancer les images (`vi.useFakeTimers({ toFake: ['requestAnimationFrame', 'setTimeout'] })`, `vi.advanceTimersToNextFrame()`), puis : `telemetry.length === 3600` et `telemetry.at(-1).rx_bps === 3999`. Deuxième test : `document.visibilityState = 'hidden'`, 10 événements, aucune mise à jour de `telemetry` ; retour à `visible` + une image → les 10 échantillons sont là.
- [ ] **Step 2: Run** `npx vitest run src/hooks/useHelios.test.ts` — Expected: FAIL.
- [ ] **Step 3: Implement** : tampon en `useRef`, vidé par un seul `requestAnimationFrame` en attente ; hors écran, on tamponne (borné à `MAX_TELEMETRY`) sans planifier d'image, et on vide au retour de visibilité.
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `perf(web): batch telemetry per frame and keep an hour of samples`.

### Task 6: Coquille — menu sombre, en-tête, voile de page

**Files:**
- Modify: `web/src/components/AppShell.tsx`, `web/src/App.tsx`, `web/src/theme.ts` (retirer `RAIL_WIDTH`)
- Test: `web/src/components/rendering.test.tsx`

**Interfaces:**
- Consumes: `NAV_ITEMS`, `hashFor` (tâche 2) ; jetons `palette.nav`, `palette.pageWash`, `SIDEBAR_WIDTH` (tâche 1) ; `warningsBySection` (tâche 3) ; `useGatewayFacts` (tâche 4).
- Produces: `AppShell` props `{ nav: NavId; onNav: (id: NavId) => void; status: Status | null; wsStatus: WsStatus; warnings: Partial<Record<NavId, number>>; domainId: string | null; headerActions?: ReactNode; children: ReactNode }`.

Contenu exact : menu fixe de 220 px, fond `nav.background`, logo `HeliosMark` + « Helios » ; entrées dans l'ordre de `NAV_ITEMS`, entrée active sur `nav.active` avec liseré gauche 3 px `nav.accent` et `aria-current="page"` ; compteur ambre à droite d'une entrée si `warnings[id] > 0`. Pied : trois lignes « Hôte » (`window.location.hostname`), « Version » (`status?.version` ou `—`), « Domaine » (`domainId` tronqué `abcd…wxyz`, ou `—`), police mono. En-tête : titre = `navItem(nav).label`, indicateur WebSocket (`WebSocket connecté` / `WebSocket : connexion` / `WebSocket coupé`), sélecteur de thème existant, puis `headerActions`. La zone principale porte `background: palette.pageWash`. Dans `App.tsx`, `headerActions` = `TunnelControls` (sortis de la Vue d'ensemble), `warnings` et `domainId` calculés depuis `useGatewayFacts` + `buildChecks`.

- [ ] **Step 1: Write the failing tests** : rendu avec `warnings={{ pki: 1 }}` → l'entrée « PKI & confiance » montre `1` ; l'entrée active a `aria-current="page"` ; clic sur « Pairs » appelle `onNav('peers')` ; `domainId` de 32 caractères affiché tronqué ; `status={null}` → « Version — ».
- [ ] **Step 2: Run** `npx vitest run src/components/rendering.test.tsx` — Expected: FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): dark sidebar shell and D3 page wash`.

### Task 7: Vue d'ensemble

**Files:**
- Modify: `web/src/views/Overview.tsx` (réécriture)
- Create: `web/src/overview/ChecksCard.tsx`, `web/src/overview/ThroughputCard.tsx`, `web/src/overview/ConnectedPeersCard.tsx`
- Delete: `web/src/components/NetworkStats.tsx` (remplacé), et ses usages
- Test: `web/src/views/rendering.test.tsx`

**Interfaces:**
- Consumes: `buildChecks`, `verdict`, `isConnected` (tâche 3) ; `GatewayFacts` (tâche 4) ; `telemetry` (tâche 5) ; `palette.traffic` (tâche 1).
- Produces: `OverviewView` props `{ status: Status | null; facts: GatewayFacts; telemetry: TelemetrySample[]; tunnelUpSince: Date | null; onNavigate: (id: NavId) => void }`.

Mise en page : grille deux colonnes `minmax(320px, 0.9fr) 1.6fr`, pleine largeur.
- **ChecksCard** : en tête, voyant + verdict + « Dernier contrôle HH:MM:SS » ; puis une ligne par contrôle (voyant de la tonalité — `unknown` en gris `state.down.main`, `pq` en `tertiary.main` —, libellé, détail, valeur, chevron) ; la ligne est un bouton qui appelle `onNavigate(check.target)`.
- **ThroughputCard** : titre selon le ruling « Débit » ; valeurs instantanées RX et TX (`formatBps`) dans leurs couleurs ; deux polylignes SVG (RX `traffic.rx`, TX `traffic.tx`) normalisées sur le maximum de la fenêtre ; légende « RX » / « TX ». Sans échantillon : « En attente de télémétrie ». Composant mémoïsé (`React.memo`).
- **ConnectedPeersCard** : titre `Pairs connectés · <c> / <n>` ; lien « Tous les pairs » → `onNavigate('peers')` ; colonnes Pair, VIP, Mode, PSK, RX / TX, Handshake ; Mode = `ML-KEM` si plancher `ml_kem`, `PSK statique` si `static_psk`, `WireGuard` sinon ; PSK = `—` avec info-bulle « Disponible avec la télémétrie PSK » ; RX / TX = `formatBytes(rx) / formatBytes(tx)` (`—` si `null`) ; Handshake = `formatAge` (`—` si `null`). Lignes triées par nom, mémoïsées par `public_key`.

- [ ] **Step 1: Write the failing tests** :
  - `status={null}` → « En attente du démon » visible, aucune exception ;
  - statut avec un pair connecté PQ et un pair périmé → « Pairs connectés · 1 / 2 » ;
  - pair connecté avec `rx_bytes`, `tx_bytes` et `last_handshake_age_seconds` à `null` → la ligne montre `—` dans RX / TX et Handshake, jamais `0` ;
  - clic sur la ligne « Certificats » → `onNavigate('pki')` ;
  - aucune télémétrie → « En attente de télémétrie » ; 3 échantillons → titre « Débit · depuis l'ouverture ».
- [ ] **Step 2: Run** `npx vitest run src/views/rendering.test.tsx` — Expected: FAIL.
- [ ] **Step 3: Implement** ; brancher `OverviewView` dans `App.tsx` avec `facts`, `telemetry`, `tunnelUpSince`, `onNavigate = setNav`.
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): overview page with checks, throughput and connected peers`.

### Task 8: Rubriques Pairs et Négociation PQ

**Files:**
- Modify: `web/src/views/Clients.tsx`
- Create: `web/src/views/Pq.tsx`
- Test: `web/src/views/rendering.test.tsx`

**Interfaces:**
- Consumes: `isConnected` (tâche 3), `fetchKeyNegotiation` (tâche 4).
- Produces: `PqView` props `{ status: Status | null }`.

- **Pairs** : `isOnline` local remplacé par `isConnected` ; colonne `PSK` ajoutée (`—`, même info-bulle qu'à la tâche 7). Textes du plancher, mot pour mot :
  - `static_psk` : « Ce pair utilise un PSK statique : il ne tourne pas. Seule une édition locale de network.toml change ce plancher. »
  - `ml_kem` : « Seule une négociation ML-KEM est acceptée. Seule une édition locale de network.toml peut redescendre ce plancher. »
- **Négociation PQ** : carte « Service » (Port : `key_negotiation_port` ou `Désactivé` ; Nom de serveur ; Empreinte du certificat PQ `pq_certificate_sha256` en mono ; `fetchKeyNegotiation` rendant `null` → la carte dit « Service de négociation désactivé ») ; ligne « Rotation PSK · Indisponible » ; tableau des pairs à identité PQ (`minimum_key_negotiation_mode !== null`) : Pair, Plancher, État (`Connecté` / `Hors ligne`), Handshake, Génération PSK (`—`), Âge PSK (`—`). La section « Négociation post-quantique » de `SecurityView` y déménage.

- [ ] **Step 1: Write the failing tests** : plus aucun texte ne contient « classique » ni « ne tourne jamais » (`queryByText(/classique|ne tourne jamais/)` nul sur Pairs) ; `fetchKeyNegotiation` mocké à `null` → « Service de négociation désactivé » ; pair PQ hors ligne → « Hors ligne » ; colonne PSK montre `—`.
- [ ] **Step 2: Run** `npx vitest run src/views/rendering.test.tsx` — Expected: FAIL.
- [ ] **Step 3: Implement** ; dans `App.tsx`, `pq → PqView`.
- [ ] **Step 4: Run** `npm run test:unit` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): peers and PQ negotiation sections`.

### Task 9: Rubriques PKI, Réseau, Système ; chargement à la demande

**Files:**
- Create: `web/src/views/Pki.tsx`, `web/src/views/Network.tsx`, `web/src/components/TrustPanel.tsx`, `web/src/components/KillSwitchCard.tsx`
- Modify: `web/src/views/System.tsx`, `web/src/App.tsx`, `web/vite.config.ts`
- Delete: `web/src/views/Security.tsx`
- Test: `web/src/views/rendering.test.tsx`

**Interfaces:**
- Consumes: `GatewayFacts` (tâche 4) ; composants existants `CertificateDomainPanel`, `GatewayIdentityActions`, `HealthPanel`, `UpdatePanel`, `EventLog`.
- Produces: `PkiView { status }`, `NetworkView { status; facts; currentState; onSplitTunnelChange }`, `SystemView { status; events }`.

Répartition :
- **PKI & confiance** : `CertificateDomainPanel`, `TrustPanel` (extrait de `Security.tsx` tel quel), carte « Supervision » avec deux lignes « Refus de trust update · Indisponible » et « Canal Astra · Indisponible ».
- **Réseau & filtrage** : `KillSwitchCard` (extrait tel quel), « Politique appliquée » et « SSH d'administration » (depuis `Security.tsx`), « Split-tunneling » et l'état IPv6 (depuis `System.tsx`), carte « DNS et MTU » reprenant les valeurs des contrôles `dns` et `mtu` (même calcul via `buildChecks`, pas de deuxième arithmétique).
- **Système** : `HealthPanel`, `UpdatePanel`, version du démon, « Journal complet » (`EventLog`).
- `App.tsx` : `PeersView`/`PqView`/`PkiView`/`NetworkView`/`SystemView` en `React.lazy` sous un `Suspense` (repli : `LinearProgress` MUI), la Vue d'ensemble en import direct.
- `vite.config.ts` : un morceau `vendor` pour `react`, `react-dom`, `@mui/*`, `@emotion/*` (`build.rollupOptions.output.manualChunks` ; si Vite 8 le refuse, l'équivalent `build.rolldownOptions.output.advancedChunks`).

- [ ] **Step 1: Write the failing tests** : chaque rubrique se monte avec `status={null}` et des faits `null` sans exception ; PKI avec `fetchCertificateDomain` mocké à `null` ne plante pas et montre « Canal Astra » ; Réseau montre « 86.54.11.100, 86.54.11.200 » pour `client_dns: null` ; `SecurityView` n'est plus importable.
- [ ] **Step 2: Run** `npx vitest run src/views/rendering.test.tsx` — Expected: FAIL.
- [ ] **Step 3: Implement**.
- [ ] **Step 4: Run** `npm run test:unit` puis `npm run build` — Expected: tests verts ; la sortie de build liste un morceau `vendor` et un morceau par rubrique chargée à la demande. Noter dans le message de commit la taille compressée du point d'entrée avant (185 Ko) et après.
- [ ] **Step 5: Commit** `feat(web): PKI, network and system sections, loaded on demand`.
