# Console Helios — lot 2 (données) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Servir depuis `helios-api` les six données du §5.5 (PSK par pair, bilan des rotations, refus de trust update, canal Astra, MTU, débit 24 h) et les brancher dans la console, à la place des « Indisponible » du lot 1.

**Architecture:** Chaque donnée vit en mémoire et suit le modèle déjà en place pour `peer_runtime` et `ipv6` : le propriétaire (orchestrateur, négociation, canal Astra) publie un instantané ou un compteur, l'API le lit et ne peut rien modifier. Ce qui n'appartient qu'à l'API (refus de trust update) est enregistré dans l'API même. Les lectures passent par les routes de console existantes (`/api/status`) et deux routes nouvelles du même groupe (`GET /api/supervision`, `GET /api/throughput`), jamais par une route servie aux pairs.

**Tech Stack:** Rust (axum, tokio, serde, async-trait) dans `helios-api`, `heliosd`, `astra-channel` ; React 19 + MUI 9 + Vitest dans `web/`.

**Spec:** `docs/superpowers/specs/2026-12-05-console-helios-refonte-design.md` (§5.3, §5.5, §6, §9 « Lot 2, exposition »).

## Global Constraints

- Lot 2 exposition : « les nouvelles données passent par les routes de lecture de la console, comme `/api/status` et `/api/trust` aujourd'hui ; aucune n'est servie aux pairs. » Les routes nouvelles s'ajoutent au `Router` de lecture de `crates/helios-api/src/lib.rs` (à côté de `/api/status`), jamais à `admin` (mutations) ni à `authenticated_peer`.
- « Ces données sont en mémoire et repartent de zéro au redémarrage du démon ; l'interface le dit (« depuis le démarrage » quand la fenêtre est plus courte que 24 h). » Chaque agrégat porte sa fenêtre réelle en secondes (`window_seconds`).
- Rien de secret ni de libre : jamais de PSK, de clé privée, de motif de refus en texte libre. Un refus de trust update s'expose par sa **classe** (la variante de `TrustUpdateRefusal`, déjà servie au pair comme statut HTTP) ; un échec du canal Astra par sa classe (`tls`, `pin`, `io`). Spec NEGOCIATION-DE-CLE-V5 §5.3 : le motif réel reste au journal protégé.
- L'API ne tient aucun backend : elle lit des instantanés (`Arc<RwLock<…>>`) ou des traits implémentés par `heliosd`, comme `PskReleaseHandler` et `TrustUpdateHandler`.
- Noms JSON en `snake_case`, dans le style de `StatusResponse` (spec §8).
- Compilation Rust uniquement par `scripts/wsl-cargo …` depuis le worktree (cache partagé `~/.cache/helios-target`), jamais `cargo` nu. En cas d'erreur sur un type d'un autre crate qui ne correspond pas aux sources : `touch crates/<crate>/src/*.rs` et relancer.
- Console : aucun sondage quand l'onglet est caché (`ECOCONCEPTION.md`) ; textes français avec l'apostrophe typographique (’) ; RX en `palette.traffic.rx`, TX en `palette.traffic.tx`.
- Un contrôle dont la donnée manque reste gris « Indisponible » et neutre (spec §5.3, §9).

## Review Focus

1. Démon redémarré il y a 10 min : toutes les fenêtres valent ~600 s et la console dit « depuis le démarrage », pas « 24 h » (tests T2, T6, T8, T9).
2. Gateway sans négociation de clé ni domaine de confiance ni canal Astra : `/api/status`, `/api/supervision` répondent 200 avec `null`/`configured: false`, la console affiche « Indisponible » / « Non configuré » sans erreur (tests T1, T2, T4, T8).
3. Compteurs du pair remis à zéro (rechargement à chaud) pendant un PSK : `bytes_carried` ne devient jamais négatif ni énorme (test T2).
4. Minutes sans échantillon (tunnel coupé, démon en pause) : l'historique ne les invente pas et la courbe ne relie pas deux points éloignés comme s'ils étaient voisins (tests T6, T9).
5. Rafale de refus de trust update (client bloqué qui réessaie) : l'anneau reste borné à 64 entrées et le compte 24 h reste exact (test T1).

---

### Task 1: Refus de trust update — anneau borné et route de supervision

**Files:**
- Create: `crates/helios-api/src/supervision.rs`
- Modify: `crates/helios-api/src/lib.rs` (champ `AppState::trust_refusals`, module, route `GET /api/supervision`), `crates/helios-api/src/certificates/trust_update.rs` (branche `Err(refusal)` vers la ligne 186)
- Test: `crates/helios-api/src/supervision.rs` (`#[cfg(test)] mod tests`), `crates/helios-api/src/certificates/tests.rs`

**Interfaces:**
- Produces:
  - `pub struct TrustRefusalLog` (interne `std::sync::Mutex<VecDeque<TrustRefusalEntry>>`, capacité `TRUST_REFUSAL_CAPACITY = 64`), `fn record(&self, public_key: &str, peer: Option<String>, class: &'static str, at_unix: u64)`, `fn view(&self, now_unix: u64, window_seconds: u64) -> TrustRefusalsView`.
  - `#[derive(Serialize, Clone)] pub struct TrustRefusalEntry { pub peer: Option<String>, pub public_key: String, pub class: &'static str, pub at_unix: u64 }`.
  - `#[derive(Serialize)] pub struct TrustRefusalsView { pub window_seconds: u64, pub count: u32, pub recent: Vec<TrustRefusalEntry> }` — `count` = entrées avec `at_unix >= now - window`, `recent` = les 10 plus récentes, la plus récente d'abord.
  - `pub fn refusal_class(refusal: &TrustUpdateRefusal) -> &'static str` : `protocol`, `rejected`, `unavailable`, `throttled`, `conflict`, `stale`, `internal`.
  - `AppState.trust_refusals: Arc<TrustRefusalLog>` ; `AppState.started_at_unix: u64` (posé dans `AppState::new`).
  - `#[derive(Serialize)] pub struct SupervisionResponse { pub since_start_seconds: u64, pub trust_refusals: TrustRefusalsView }` servi par `pub async fn supervision(State<AppState>) -> Json<SupervisionResponse>` ; fenêtre = `min(86_400, since_start_seconds)`. T2 et T4 ajoutent des champs à cette structure.
  - Le nom du pair est résolu dans `s.network` par clé publique (`None` si inconnu).

- [ ] **Step 1: Tests qui échouent** — dans `supervision.rs` : `ring_keeps_the_64_newest` (70 `record` → `recent.len() == 10`, la plus récente en tête, et la 1re entrée enregistrée n'est plus comptée) ; `count_only_covers_the_window` (entrées à `now-90_000` et `now-10` avec fenêtre 86 400 → `count == 1`) ; `classes_are_stable` (chaque variante → la chaîne ci-dessus). Dans `certificates/tests.rs` : un `SpyHandler` qui répond `Err(TrustUpdateRefusal::Unavailable)` → après la requête, `GET /api/supervision` renvoie `trust_refusals.count == 1` et `recent[0].class == "unavailable"`.
- [ ] **Step 2:** `scripts/wsl-cargo test -p helios-api supervision` puis `… trust_update` — attendu : FAIL (module absent).
- [ ] **Step 3: Implémenter** ; l'enregistrement se fait dans la branche `Err(refusal)` du handler, avant `refusal.status().into_response()` — pas pour un corps illisible ni pour l'absence de cycle de vie (ce ne sont pas des refus de classe).
- [ ] **Step 4:** `scripts/wsl-cargo test -p helios-api` — attendu : PASS.
- [ ] **Step 5: Commit** `feat(api): keep a bounded record of trust update refusals for the console`.

### Task 2: PSK par pair et bilan des rotations — côté API

**Files:**
- Modify: `crates/helios-api/src/key_negotiation.rs` (trait et vues), `crates/helios-api/src/lib.rs` (champ `psk_telemetry`, `with_psk_telemetry`), `crates/helios-api/src/routes/peers.rs` (`PeerSummary.psk`), `crates/helios-api/src/routes/status.rs`, `crates/helios-api/src/supervision.rs` (`rotations`)
- Test: `crates/helios-api/src/routes/tests.rs`, `crates/helios-api/src/supervision.rs`

**Interfaces:**
- Consumes: `SupervisionResponse` (T1).
- Produces:
  - `#[async_trait] pub trait PskTelemetry: Send + Sync { async fn slots(&self) -> Vec<PskSlotView>; async fn rotations(&self) -> RotationSummary; }`
  - `pub struct PskSlotView { pub public_key: String, pub slot: PskSlotKind, pub generation: u64, pub age_seconds: Option<u64>, pub bytes_baseline: Option<u64> }`
  - `#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)] #[serde(rename_all = "snake_case")] pub enum PskSlotKind { Empty, Static, Committed, Preparing }`
  - `#[derive(Serialize, Clone, Copy, Default, Debug, PartialEq, Eq)] pub struct RotationSummary { pub window_seconds: u64, pub committed: u32, pub rolled_back: u32, pub expired: u32 }`
  - `#[derive(Serialize)] pub struct PeerPskView { pub slot: PskSlotKind, pub generation: u64, pub age_seconds: Option<u64>, pub lifetime_seconds: Option<u64>, pub bytes_carried: Option<u64>, pub byte_limit: Option<u64> }` ; `PeerSummary.psk: Option<PeerPskView>` (`None` sans négociation ou sans entrée pour la clé).
  - `lifetime_seconds = Some(86_400)` et `byte_limit = Some(aether::key_negotiation::NEGOTIATED_PSK_BYTE_LIMIT)` pour `Committed` seulement ; `bytes_carried = (rx + tx).checked_sub(baseline)` pour `Committed` avec runtime et baseline, sinon `None` (compteur repassé sous la baseline → `None`, jamais de bouclage).
  - `AppState.psk_telemetry: Option<Arc<dyn PskTelemetry>>` ; `SupervisionResponse.rotations: Option<RotationSummary>`.

- [ ] **Step 1: Tests qui échouent** — `status_attaches_psk_by_public_key` (fake `PskTelemetry` : un `Committed` g7, âge 3600, baseline 1000 ; runtime rx 1500 tx 700 → `psk.generation == 7`, `bytes_carried == 1200`, `lifetime_seconds == 86400`) ; `bytes_below_baseline_read_as_unknown` (baseline 5000, rx+tx 100 → `bytes_carried == null`) ; `static_slot_has_no_lifetime` ; `status_without_negotiation_has_null_psk` ; `supervision_reports_rotations_or_null`.
- [ ] **Step 2:** `scripts/wsl-cargo test -p helios-api` — attendu : FAIL.
- [ ] **Step 3: Implémenter** ; `status` appelle `slots()` une fois par requête et apparie par clé publique, comme le runtime.
- [ ] **Step 4:** `scripts/wsl-cargo test -p helios-api` — attendu : PASS.
- [ ] **Step 5: Commit** `feat(api): report each peer's PSK generation and the rotation tally`.

### Task 3: PSK et rotations — côté `heliosd`

**Files:**
- Create: `crates/heliosd/src/key_negotiation/telemetry.rs` (journal des rotations + `impl PskTelemetry for GatewayHandler`)
- Modify: `crates/heliosd/src/key_negotiation/transaction.rs` (champ `rotations` de `GatewayHandler`), `crates/heliosd/src/key_negotiation/server.rs` (initialisation, appel `record` dans le récupérateur), `crates/heliosd/src/key_negotiation/protocol.rs` (commit, rollback), `crates/heliosd/src/key_negotiation/mod.rs`, `crates/heliosd/src/daemon.rs` (`state.with_psk_telemetry(...)` à côté de `with_psk_release`)
- Test: `crates/heliosd/src/key_negotiation/telemetry.rs`

**Interfaces:**
- Consumes: `PskTelemetry`, `PskSlotView`, `PskSlotKind`, `RotationSummary` (T2).
- Produces:
  - `pub(super) struct RotationLog` (`std::sync::Mutex<VecDeque<(Instant, RotationEvent)>>`, élagage des entrées de plus de 24 h à chaque écriture, plafond 100 000), `pub(super) enum RotationEvent { Committed, RolledBack, Expired }`, `fn record(&self, event: RotationEvent, at: Instant)`, `fn summary(&self, now: Instant, started: Instant) -> RotationSummary` (`window_seconds = min(86_400, now - started)`).
  - `GatewayHandler.rotations: RotationLog` et `GatewayHandler.started: Instant`.
- Où enregistrer :
  - `Committed` : après le `slot.state = match mode { … }` du commit (`protocol.rs` vers la ligne 634), pour les deux modes.
  - `RolledBack` : dans `rollback` (`protocol.rs` vers la ligne 657).
  - `Expired` : dans `spawn_psk_reclaimer`, quand la raison vient de `MAX_PSK_LIFETIME` ou du plafond d'octets. Ce n'est pas le cas d'un handshake périmé, puisque le pair est parti. Pour l'exprimer, `reclaimable` renvoie la raison typée `enum ReclaimReason { Lifetime, Bytes, Stale }` à la place de la seule chaîne, et la chaîne du journal reste identique.
- `slots()` lit `transactions` sous verrou et projette chaque `PeerSlot` : `Empty` → `Empty`, `ConfiguredStatic` → `Static`, `Committed(i)` → `Committed` avec `age_seconds = i.installed_at.elapsed()` et `bytes_baseline = i.bytes_baseline`, l'état candidat → `Preparing`. Aucun champ de `InstalledPsk` autre que ceux-là ne sort.

- [ ] **Step 1: Tests qui échouent** — `summary_counts_the_last_24_hours` (événements à t-25 h et t-1 h → seul le second compte) ; `window_is_capped_by_uptime` (démarrage il y a 600 s → `window_seconds == 600`) ; `reclaim_reasons_are_typed` (un slot âgé de 24 h → `ReclaimReason::Lifetime`, un handshake périmé → `Stale`) ; `slots_never_expose_more_than_the_view` (slot `Committed` → `PskSlotView` avec génération et âge).
- [ ] **Step 2:** `scripts/wsl-cargo test -p heliosd key_negotiation` — attendu : FAIL.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4:** `scripts/wsl-cargo test -p heliosd key_negotiation` puis `scripts/wsl-cargo clippy -p heliosd --all-targets` — attendu : PASS, aucun avertissement.
- [ ] **Step 5: Commit** `feat(heliosd): publish PSK slots and the rotation tally to the console`.

### Task 4: Canal Astra — santé du canal privé

**Files:**
- Create: `crates/astra-channel/src/health.rs`
- Modify: `crates/astra-channel/src/lib.rs`, `crates/astra-channel/src/transport.rs` (`PinnedHttpClient::request` et `request_bounded` enregistrent l'issue), `crates/astra-channel/src/authority_client.rs` (`with_health`), `crates/heliosd/src/astra_channel.rs` (`channel_health()`, `authority_client()` y attache la santé, `impl AstraChannelStatus`), `crates/heliosd/src/daemon.rs`, `crates/helios-api/src/supervision.rs`, `crates/helios-api/src/lib.rs`
- Test: `crates/astra-channel/src/health.rs`, `crates/helios-api/src/supervision.rs`

**Interfaces:**
- Produces:
  - Dans `astra-channel` : `pub struct ChannelHealth` (`std::sync::Mutex<ChannelHealthSnapshot>`), `fn record_success(&self, at_unix: u64)`, `fn record_failure(&self, class: &'static str, at_unix: u64)`, `fn snapshot(&self) -> ChannelHealthSnapshot` ; `#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)] pub struct ChannelHealthSnapshot { pub last_success_unix: Option<u64>, pub last_failure_unix: Option<u64>, pub last_failure_class: Option<&'static str> }` ; `impl ChannelError { pub fn reachability_class(&self) -> Option<&'static str> }` → `Some("tls")`, `Some("pin")`, `Some("io")` pour `Tls`, `Pin`, `Io` ; `None` pour `Status`, `Body`, `Plan` (Astra a répondu : le canal est joignable, donc succès).
  - `AstraLifecycleClient::with_health(self, health: Arc<ChannelHealth>) -> Self`.
  - Dans `helios-api` : `pub trait AstraChannelStatus: Send + Sync { fn view(&self) -> AstraChannelView; }` ; `#[derive(Serialize)] pub struct AstraChannelView { pub configured: bool, pub address: Option<String>, pub last_success_unix: Option<u64>, pub last_failure_unix: Option<u64>, pub last_failure_class: Option<&'static str> }` ; `AppState.astra_channel: Option<Arc<dyn AstraChannelStatus>>` (`with_astra_channel`) ; `SupervisionResponse.astra_channel: AstraChannelView` (`configured: false` et le reste à `null` quand le champ vaut `None`).
  - Dans `heliosd` : `pub fn channel_health() -> Arc<ChannelHealth>` (un `OnceLock` du processus). `authority_client()` construit le client avec `.with_health(channel_health())`. Le démon pose `with_astra_channel` seulement quand `AstraChannel::load()` renvoie `Some`, avec l'adresse de `authority_client()?.address()`.
- Seuls les échanges que la gateway lance vers Astra sont comptés. ADR-008 §7 : la console expose l'état de l'émetteur Astra.

- [ ] **Step 1: Tests qui échouent** — `failure_then_success_keeps_both_times` ; `status_and_plan_errors_count_as_reachable` (`reachability_class` → `None`) ; `io_error_is_unreachable` ; côté API, `supervision_without_channel_reads_not_configured` (`configured == false`, `address == null`).
- [ ] **Step 2:** `scripts/wsl-cargo test -p astra-channel health` et `scripts/wsl-cargo test -p helios-api supervision` — attendu : FAIL.
- [ ] **Step 3: Implémenter** ; l'enregistrement se fait en un point de `PinnedHttpClient` (après la requête : `Ok` ou erreur sans classe → succès ; erreur classée → échec), horodaté `SystemTime::now()`.
- [ ] **Step 4:** `scripts/wsl-cargo test -p astra-channel -p helios-api -p heliosd` — attendu : PASS.
- [ ] **Step 5: Commit** `feat(astra-channel): record the private channel's reachability for the console`.

### Task 5: MTU dans `/api/status`

**Files:**
- Modify: `crates/helios-api/src/lib.rs` (`ConsoleFeeds`, `MtuObservation`, champ `AppState::feeds`), `crates/helios-api/src/routes/status.rs` (`StatusResponse.mtu`), `crates/heliosd/src/orchestrator/mod.rs` (`run` reçoit `feeds: ConsoleFeeds`), `crates/heliosd/src/orchestrator/probes.rs` (`spawn_mtu_probe` écrit l'observation), `crates/heliosd/src/daemon.rs`
- Test: `crates/helios-api/src/routes/tests.rs`, `crates/heliosd/src/orchestrator/tests.rs`

**Interfaces:**
- Produces:
  - `#[derive(Serialize, Clone, Debug, PartialEq, Eq)] pub struct MtuObservation { pub wan_iface: String, pub transport_mtu: u16, pub tunnel_mtu: u16, pub mss: u16 }`.
  - `#[derive(Clone, Default)] pub struct ConsoleFeeds { pub mtu: Arc<RwLock<Option<MtuObservation>>> }` (T6 y ajoute `throughput`) ; `AppState.feeds: ConsoleFeeds` ; `StatusResponse.mtu: Option<MtuObservation>`.
  - La sonde écrit `Some(MtuObservation { wan_iface, transport_mtu: transport, tunnel_mtu: mtu, mss })` juste avant l'envoi de `HeliosEvent::MtuDiscovered`, que rien ne remplace. La dernière mesure reste tant qu'aucune autre ne l'écrase.

- [ ] **Step 1: Tests qui échouent** — `status_reports_the_last_mtu_observation` (feed posé → JSON `mtu.tunnel_mtu`, `mtu.wan_iface`) ; `status_mtu_is_null_before_any_probe` ; côté orchestrateur, un test en simulation (`dry_run`) qui vérifie qu'après la montée le feed vaut `Some` avec `transport_mtu == aether::mtu::MTU_TRANSPORT_DEFAUT`.
- [ ] **Step 2:** `scripts/wsl-cargo test -p helios-api status_` et `scripts/wsl-cargo test -p heliosd orchestrator` — attendu : FAIL.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4:** les deux commandes — attendu : PASS.
- [ ] **Step 5: Commit** `feat(api): serve the measured tunnel MTU in the status`.

### Task 6: Historique du débit sur 24 h

**Files:**
- Create: `crates/helios-api/src/throughput.rs`
- Modify: `crates/helios-api/src/lib.rs` (`ConsoleFeeds.throughput`, route `GET /api/throughput`), `crates/heliosd/src/orchestrator/telemetry.rs` (`spawn_telemetry_loop` alimente l'historique), `crates/heliosd/src/orchestrator/mod.rs`
- Test: `crates/helios-api/src/throughput.rs`, `crates/heliosd/src/orchestrator/telemetry.rs`

**Interfaces:**
- Consumes: `ConsoleFeeds` (T5).
- Produces:
  - `pub const THROUGHPUT_MINUTES: usize = 1440;` ; `pub struct ThroughputHistory` avec `fn record(&mut self, rx_bytes: u64, tx_bytes: u64, now_unix: u64)` qui cumule dans la minute `now_unix / 60` et pousse la minute terminée quand la minute change ; `fn view(&self, iface: &str) -> ThroughputView`.
  - `#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)] pub struct ThroughputPoint { pub minute_unix: u64, pub rx_bytes: u64, pub tx_bytes: u64 }` (`minute_unix` = début de minute, multiple de 60).
  - `#[derive(Serialize)] pub struct ThroughputView { pub interval_seconds: u64 /* 60 */, pub iface: String, pub points: Vec<ThroughputPoint>, pub rx_bytes_total: u64, pub tx_bytes_total: u64 }`. Seules les minutes **terminées** sont servies, dans l'ordre chronologique, sans comblement des minutes manquantes. Les totaux portent sur les points servis.
  - `ConsoleFeeds.throughput: Arc<RwLock<ThroughputHistory>>` ; `GET /api/throughput` → `Json<ThroughputView>` (interface = `primary_wan_iface()` de `s.network`).
  - La boucle de télémétrie enregistre, à chaque tick qui a un précédent, les deltas d'octets saturés : les mêmes que `telemetry_event`, avant leur passage en bits.

- [ ] **Step 1: Tests qui échouent** — `keeps_at_most_1440_minutes` (1500 minutes → 1440 points, le plus ancien éliminé) ; `partial_minute_is_not_served` ; `missing_minutes_are_not_invented` (minutes 0 et 5 → deux points, `minute_unix` 0 et 300) ; `totals_cover_the_served_points` ; côté boucle, `deltas_feed_the_history` (deux échantillons → `record` reçoit les octets, pas les bits).
- [ ] **Step 2:** `scripts/wsl-cargo test -p helios-api throughput` et `scripts/wsl-cargo test -p heliosd telemetry` — attendu : FAIL.
- [ ] **Step 3: Implémenter** (`VecDeque` borné).
- [ ] **Step 4:** `scripts/wsl-cargo test -p helios-api -p heliosd` puis `scripts/wsl-cargo clippy -p helios-api -p heliosd -p astra-channel --all-targets` — attendu : PASS.
- [ ] **Step 5: Commit** `feat(api): keep a 24-hour per-minute throughput history`.

### Task 7: Console — types, lectures, cadence

**Files:**
- Modify: `web/src/types.ts`, `web/src/api.ts`, `web/src/hooks/useGatewayFacts.ts`
- Create: `web/src/hooks/useThroughputHistory.ts`
- Test: `web/src/api.test.ts`, `web/src/hooks/useGatewayFacts.test.ts`, `web/src/hooks/useThroughputHistory.test.ts`

**Interfaces:**
- Consumes: les formes JSON de T1 à T6, telles qu'écrites ci-dessus.
- Produces:
  - Types TypeScript du même nom que les structures Rust : `PskSlotKind`, `PeerPskView`, `RotationSummary`, `TrustRefusalEntry`, `TrustRefusalsView`, `AstraChannelView`, `Supervision` (`since_start_seconds`, `rotations`, `trust_refusals`, `astra_channel`), `MtuObservation`, `ThroughputPoint`, `ThroughputView`.
  - `PeerSummary.psk?: PeerPskView | null` ; `Status.mtu?: MtuObservation | null` (optionnels : une gateway plus ancienne ne les sert pas).
  - `fetchSupervision(): Promise<Supervision | null>` (`null` sur 404, comme `fetchCertificateDomain`) ; `fetchThroughput(): Promise<ThroughputView | null>` (même règle).
  - `GatewayFacts.supervision: Supervision | null`, lu avec les quatre autres faits à la même cadence (`FACTS_REFRESH_MS`).
  - `THROUGHPUT_REFRESH_MS = 60_000` ; `useThroughputHistory(): ThroughputView | null`, même schéma que `useGatewayFacts` : lecture au montage, intervalle seulement quand l'onglet est visible, relecture immédiate au retour.

- [ ] **Step 1: Tests qui échouent** — `fetchSupervision` sur 404 donne `null` ; `useGatewayFacts` expose `supervision` et un rejet ne vide que ce champ ; `useThroughputHistory` ne lit pas quand l'onglet est caché et relit au retour.
- [ ] **Step 2:** `cd web && npx vitest run src/api.test.ts src/hooks` — attendu : FAIL.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4:** `npm run test:unit` et `npx tsc --noEmit` — attendu : PASS.
- [ ] **Step 5: Commit** `feat(web): read supervision and throughput history from the gateway`.

### Task 8: Console — contrôles du lot 2 et colonnes PSK

**Files:**
- Create: `web/src/components/PskCell.tsx`
- Modify: `web/src/overview/checks.ts`, `web/src/App.tsx` (`CheckInput.supervision`), `web/src/overview/ConnectedPeersCard.tsx`, `web/src/views/Clients.tsx`, `web/src/views/Pq.tsx`
- Test: `web/src/overview/checks.test.ts`, `web/src/views/rendering.test.tsx`

**Interfaces:**
- Consumes: `Supervision`, `PeerPskView`, `MtuObservation` (T7).
- Produces: `CheckInput.supervision: Supervision | null` ; `PskCell({ psk }: { psk: PeerPskView | null | undefined })`.
- Règles exactes :

| Contrôle | Détail | Valeur | Ton |
| --- | --- | --- | --- |
| Rotation PSK | `24 h glissantes` si `rotations.window_seconds >= 86400`, sinon `Depuis le démarrage` | `<committed> OK · <rolled_back + expired> échec` (pluriel `échecs` si ≠ 1) | `ok` si échecs = 0, sinon `warn` ; `rotations == null` → « Indisponible », `unknown` |
| Trust update | dernier refus : `<peer ?? 8 premiers car. de la clé> · <class> · HH:MM` ; sans refus : `Aucun refus` + suffixe de fenêtre comme ci-dessus | `<count> refus` | `ok` si 0, sinon `warn` |
| Canal Astra | `mTLS <address>` ; non configuré : `Autorité Astra` | `Joignable` si `last_success_unix` est plus récent que `last_failure_unix` ; `Injoignable` si le dernier échange est un échec ; `Configuré` sans aucun échange ; `Non configuré` si `configured` est faux | `ok`, `bad`, `unknown`, `unknown` |
| MTU | `Dérivée du WAN <wan_iface> (<transport_mtu>)` | `<tunnel_mtu>` | `ok` ; sans `status.mtu`, repli sur la règle du lot 1 (MSS + 40) |

- `PskCell` : `Committed` → `g<generation> · <formatAge(age_seconds)>`, avec l'info-bulle « Durée de vie <pct> % · volume <pct> % » quand les deux plafonds sont connus ; `Static` → `Statique` ; `Empty` / `Preparing` / absent → `—`, avec l'info-bulle actuelle « Disponible avec la télémétrie PSK » remplacée par « Aucun PSK négocié ». Elle remplace les trois copies de la cellule « — ». Dans `Pq.tsx`, la colonne « Génération PSK » montre `g<generation>` et « Âge PSK » `formatAge`.
- `Pq.tsx`, carte Service : la ligne « Rotation PSK » montre la valeur du contrôle `rotation`, lue dans `checks` et non recalculée.

- [ ] **Step 1: Tests qui échouent** — un test par ligne du tableau, avec les cas limites : 1 échec au singulier, fenêtre de 600 s → « Depuis le démarrage », canal jamais utilisé → « Configuré », `supervision == null` → les trois contrôles en « Indisponible ». Pour `PskCell` : `Committed` g12, âge 7200 → « g12 · 2 h » (selon `formatAge`), `Static` → « Statique ».
- [ ] **Step 2:** `npx vitest run src/overview src/views` — attendu : FAIL.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4:** `npm run test:unit` et `npx tsc --noEmit` — attendu : PASS.
- [ ] **Step 5: Commit** `feat(web): wire the rotation, trust, Astra and MTU checks and the PSK columns`.

### Task 9: Console — débit 24 h et supervision PKI

**Files:**
- Modify: `web/src/overview/ThroughputCard.tsx`, `web/src/views/Overview.tsx`, `web/src/App.tsx` (`useThroughputHistory`), `web/src/views/Pki.tsx` (carte « Supervision »)
- Test: `web/src/views/rendering.test.tsx`

**Interfaces:**
- Consumes: `ThroughputView`, `useThroughputHistory` (T7) ; `Supervision` (T7) ; `checks` (T8).
- Règles :
  - Titre « Débit · 24 h » quand l'historique couvre au moins 1 440 minutes, sinon « Débit · depuis le démarrage ». Sans historique (`null`), le comportement du lot 1 reste tel quel (« Débit · depuis l’ouverture », courbe WebSocket).
  - RX et TX instantanés : dernier échantillon WebSocket, comme aujourd'hui. Cumul : `rx_bytes_total` / `tx_bytes_total` en `formatBytes`, avec le libellé « Cumul ».
  - Courbe : un point par minute, débit moyen `bytes * 8 / 60` en bit/s, abscisse = `minute_unix`. Un trou de plus de 2 minutes coupe le tracé : une polyligne par segment continu.
  - Les polylignes restent mémoïsées sur l'objet `ThroughputView` et ne bougent pas au tick de 1 s.
  - PKI, carte « Supervision » : la ligne « Refus de trust update » montre la valeur du contrôle `trust` et liste au plus 5 entrées `recent` (pair, classe, heure locale HH:MM). La ligne « Canal Astra » montre la valeur et le détail du contrôle `astra`, plus l'heure du dernier succès.

- [ ] **Step 1: Tests qui échouent** — historique de 30 minutes → « Débit · depuis le démarrage » et « Cumul » affichés ; 1 440 minutes → « Débit · 24 h » ; minutes 0 à 2 puis 10 à 12 → deux `polyline` ; PKI avec deux refus → deux lignes listées.
- [ ] **Step 2:** `npx vitest run src/views/rendering.test.tsx` — attendu : FAIL.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4:** `npm run test:unit`, `npx tsc --noEmit`, `npm run build` ; puis la régression complète `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 nice -n 10 bash scripts/regression.sh`, lancée en arrière-plan avec lecture du journal — attendu : vert (un `cargo audit` absent n'est pas une régression).
- [ ] **Step 5: Commit** `feat(web): 24-hour throughput and PKI supervision`.
