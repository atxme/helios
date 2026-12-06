# Renouvellement du PSK sur lien étroit — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** à l'échéance de 80 % (ou sur le bouton manuel), Orion renouvelle le PSK par une renégociation sur le port public quand la MTU du tunnel ne porte pas un datagramme QUIC, sans démonter l'adaptateur.

**Architecture:** `aether::mtu` donne le plancher de MTU qu'exige QUIC selon la famille d'adresse ; le backend WireGuard retient la MTU appliquée à l'adaptateur ; `backend::renewal` décide du chemin (`RenewalPath`) ; le contrôleur appelle soit le renouvellement dans le tunnel existant, soit `connect()` sur le même profil (chemin de la reprise §12.5).

**Tech Stack:** Rust (tokio, async-trait), `quinn` via `aether-key-negotiation`.

**Spec:** `docs/superpowers/specs/2026-12-06-renouvellement-mtu-design.md`

## Global Constraints

- Worktree `~/helios-wt/renouvellement-mtu`, branche `feat/renouvellement-mtu` ; toute compilation par `scripts/wsl-cargo` (cache unique, jamais de `target/` propre).
- Code, commentaires et journaux techniques en anglais ; messages montrés à l'utilisateur (`ClientEvent::log`) en français, comme leurs voisins.
- Commits conventionnels en anglais, terminés par `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` ; aucune version modifiée à la main ; pas de `TODO`.
- Constantes : charge utile QUIC minimale **1200** ; UDP **8** ; IPv4 **20**, IPv6 **40** ; plancher de MTU du tunnel **1228** (IPv4) et **1248** (IPv6).
- L'adaptateur n'est jamais démonté par ce chemin (pas de `disconnect`, pas de `down`).
- MTU inconnue (`None`) ou route de renouvellement introuvable : comportement actuel, renouvellement dans le tunnel.
- Ne pas toucher `formal/`.

## Review Focus

1. Gateway jointe en IPv6 dans le tunnel (`heliosd_url` IPv6) : plancher 1248, pas 1228 — Task 2, `renewal_path_*` IPv6.
2. Profil sans `heliosd_url` ou avec un nom d'hôte : on garde le chemin dans le tunnel (qui échoue et le dit, comme aujourd'hui), sans basculer en public — Task 2.
3. Une renégociation publique qui échoue ne se relance pas à chaque tour de boucle — Task 3, `a_narrow_renewal_is_not_retried_on_the_next_tick`.
4. PSK à 100 % sur lien étroit : rien n'est relancé, le message d'échéance reste seul — Task 3, `an_expired_psk_on_a_narrow_link_starts_nothing`.
5. L'adaptateur reste monté pendant tout le geste — assertion `adapter_is_up()` dans les tests de Task 3.

---

### Task 1: plancher de MTU QUIC dans `aether::mtu`

**Files:**
- Modify: `crates/aether/src/mtu.rs` (constantes près de `MTU_MIN_IPV6`, fonction près de `carries_ipv6`, tests dans `mod tests`)
- Modify: `crates/aether-key-negotiation/src/endpoint.rs:82` (`SAFE_UDP_PAYLOAD`)

**Interfaces:**
- Produces: `pub const QUIC_MIN_UDP_PAYLOAD: u32 = 1200;`, `pub const UDP_HEADER: u32 = 8;`, `pub fn quic_tunnel_mtu_floor(destination: std::net::IpAddr) -> u32` (1228 pour IPv4, 1248 pour IPv6).

- [ ] **Step 1: tests qui échouent** dans `mod tests` de `mtu.rs` :

```rust
#[test]
fn quic_needs_1228_bytes_of_tunnel_over_ipv4_and_1248_over_ipv6() {
    let v4: std::net::IpAddr = "100.64.0.1".parse().unwrap();
    let v6: std::net::IpAddr = "fd3c::1".parse().unwrap();
    assert_eq!(quic_tunnel_mtu_floor(v4), 1228);
    assert_eq!(quic_tunnel_mtu_floor(v6), 1248);
    assert!(tunnel_mtu(1308) >= quic_tunnel_mtu_floor(v4));
    assert!(tunnel_mtu(1307) < quic_tunnel_mtu_floor(v4));
    assert!(tunnel_mtu(1280) < quic_tunnel_mtu_floor(v4)); // WSL2
}
```

- [ ] **Step 2:** `scripts/wsl-cargo test -p aether mtu::` → FAIL (fonction absente).
- [ ] **Step 3:** ajouter les deux constantes et `quic_tunnel_mtu_floor` (doc : RFC 9000 §14, renvoi à la conception) ; dans `endpoint.rs`, `const SAFE_UDP_PAYLOAD: u16 = aether::mtu::QUIC_MIN_UDP_PAYLOAD as u16;` en gardant l'assertion de compilation ligne 86.
- [ ] **Step 4:** `scripts/wsl-cargo test -p aether mtu::` et `scripts/wsl-cargo test -p aether-key-negotiation` → PASS.
- [ ] **Step 5: commit** `feat(aether): name the tunnel MTU QUIC needs`.

### Task 2: le backend retient sa MTU, `renewal` choisit le chemin

**Files:**
- Modify: `crates/orion-core/src/backend/mod.rs` (trait `VpnBackend`, ~l. 136)
- Modify: `crates/orion-core/src/backend/wireguard.rs:978` (mémoriser la valeur calculée)
- Modify: `crates/orion-core/src/backend/dryrun.rs` (champ + `set_tunnel_mtu`)
- Modify: `crates/orion-core/src/backend/renewal.rs` (type et fonction de décision, tests)

**Interfaces:**
- Consumes: `aether::mtu::quic_tunnel_mtu_floor` (Task 1) ; `crate::key_negotiation::renewal_route(&ClientProfile) -> Result<RenewalRoute>` (existant, `remote: SocketAddr`).
- Produces:
  - trait `VpnBackend` : `fn tunnel_mtu(&self) -> Option<u32> { None }` (méthode par défaut) ; `WireGuardBackend` renvoie la MTU passée à `InterfaceConfiguration` au dernier `up()` (`None` si la MTU du lien était illisible) ; `DryRunBackend` renvoie ce que fixe `pub fn set_tunnel_mtu(&self, mtu: Option<u32>)` (défaut `None`).
  - `renewal.rs` :
    ```rust
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RenewalPath {
        InTunnel,
        PublicPort { tunnel_mtu: u32, required: u32 },
    }
    pub(crate) fn renewal_path(tunnel_mtu: Option<u32>, profile: &ClientProfile) -> RenewalPath
    ```
    `PublicPort` seulement si `tunnel_mtu` est `Some(m)`, que `renewal_route(profile)` réussit, et que `m < quic_tunnel_mtu_floor(route.remote.ip())`.

- [ ] **Step 1: tests qui échouent** dans `renewal.rs` (`mod tests`), avec un profil de test portant `heliosd_url`, `allowed_ips`, `address`/`address_v6` et un bloc `key_negotiation` dont l'`endpoint` a un port (s'inspirer de `starting_a_same_profile_renegotiation_keeps_the_previous_receipt` dans `backend/tests.rs`) :
  - `renewal_path_keeps_the_tunnel_when_the_mtu_is_unknown` : `None` → `InTunnel` ;
  - `renewal_path_keeps_the_tunnel_at_the_ipv4_floor` : `Some(1228)` et `Some(1420)` → `InTunnel` ;
  - `renewal_path_leaves_through_the_public_port_below_the_ipv4_floor` : `Some(1227)` → `PublicPort { tunnel_mtu: 1227, required: 1228 }` ; `Some(1200)` → `PublicPort { tunnel_mtu: 1200, required: 1228 }` ;
  - `renewal_path_uses_the_ipv6_floor_for_an_ipv6_gateway` : `heliosd_url` IPv6 littéral, VIP IPv6 ; `Some(1247)` → `PublicPort { tunnel_mtu: 1247, required: 1248 }`, `Some(1248)` → `InTunnel` ;
  - `renewal_path_keeps_the_tunnel_without_a_routable_heliosd_url` : `heliosd_url: None`, puis un nom d'hôte, avec `Some(1200)` → `InTunnel`.
  - dans `backend/tests.rs` : `the_dry_run_backend_reports_the_mtu_it_was_given` (`None` par défaut, `Some(1200)` après `set_tunnel_mtu`).
- [ ] **Step 2:** `scripts/wsl-cargo test -p orion-core renewal_path` → FAIL.
- [ ] **Step 3:** implémenter la méthode du trait, le stockage dans `WireGuardBackend` (un `Mutex<Option<u32>>` ou un `AtomicU32` avec 0 pour inconnu, au choix) affecté à l'endroit où `mtu:` est calculé, `DryRunBackend::set_tunnel_mtu`, puis `RenewalPath` et `renewal_path`.
- [ ] **Step 4:** `scripts/wsl-cargo test -p orion-core` → PASS ; `scripts/wsl-cargo clippy -p orion-core --all-targets --all-features -- -D warnings` → propre.
- [ ] **Step 5: commit** `feat(orion-core): choose the renewal path from the tunnel MTU`.

### Task 3: le contrôleur renouvelle par le port public sur lien étroit

**Files:**
- Modify: `crates/orion-core/src/backend/controller.rs` (`poll_renewal`, `renew_now`, nouvelle méthode privée)
- Modify: `crates/orion-core/src/backend/slot_renewal.rs` (`settle_renewal` réutilise le report factorisé)
- Test: `crates/orion-core/src/backend/tests.rs`

**Interfaces:**
- Consumes: `VpnBackend::tunnel_mtu`, `renewal::renewal_path`, `renewal::RenewalPath` (Task 2) ; `VpnController::connect` (existant).
- Produces:
  - `impl InstalledNegotiation { pub(super) fn defer_next_attempt(&mut self, now: std::time::Instant) -> Duration }` : `failures += 1` (saturant), `next_attempt = now + retry_delay(failures)`, renvoie le délai ; `settle_renewal` (branche `Err`) l'utilise au lieu de son calcul en ligne.
  - `async fn renegotiate_on_narrow_link(&self, trigger: renewal::RenewalTrigger, tunnel_mtu: u32, required: u32, user_sink: EventSink)` dans `VpnController`.

Comportement :
- `poll_renewal` : une fois `trigger` obtenu (après les contrôles `expired` et `next_attempt` existants, inchangés), lire `self.backend.tunnel_mtu()` et le profil du reçu ; `RenewalPath::InTunnel` → `start_renewal` comme aujourd'hui ; `PublicPort` → `renegotiate_on_narrow_link`.
- `renew_now` : mêmes refus qu'aujourd'hui ; puis même aiguillage, déclencheur `Manual` ; le chemin public renvoie `Ok(())`.
- `renegotiate_on_narrow_link` : sous le verrou du reçu, `defer_next_attempt(Instant::now())` et duplication de `receipt.profile` (s'il n'y a plus de reçu : ne rien faire) ; journal `info` en français, qui contient `trigger.describe()`, « port public », la MTU du tunnel et le plancher, par exemple :
  `renouvellement de la clé post-quantique ({cause}) par le port public : la MTU du tunnel ({tunnel_mtu}) ne laisse pas passer la négociation dans le tunnel ({required} requis). Coupure de quelques secondes.`
  puis `self.connect(profile, user_sink).await`.

- [ ] **Step 1: tests qui échouent** dans `backend/tests.rs`. Contrôleur avec `DryRunBackend` monté (`mounted()`), reçu d'un profil Helios négocié avec `heliosd_url` IPv4 dans ses `allowed_ips`, `state = Up`, `dry.set_tunnel_mtu(Some(1200))`, échéance forcée par `dry.set_transfer_bytes(Some(aether::key_negotiation::psk_renewal_after_bytes()))` :
  - `a_narrow_tunnel_renews_through_the_public_port` : après `poll_renewal(log)` → une ligne contient « port public », « 1200 » et « 1228 » ; `dry.rekeyed_psks()` vide ; `ctrl.renewing` faux ; `ctrl.state() == TunnelState::Connecting` (lu juste après l'appel, sans `yield` : la tâche de `connect`, sans identités, finit en `Failed`) ; `ctrl.adapter_is_up()` ; le reçu garde `transaction_id == [7; 16]` avec `failures == 1` et `next_attempt` dans le futur.
  - `a_narrow_renewal_is_not_retried_on_the_next_tick` : après le premier `poll_renewal`, remettre `state = Up`, rappeler `poll_renewal` → une seule ligne « port public » au total.
  - `a_manual_renewal_on_a_narrow_tunnel_uses_the_public_port` : identités fournies (`ProtectedIdentityStore` en tempdir, comme `a_manual_renewal_requested_while_one_runs_is_refused_aloud`), pas d'échéance ; `renew_now` → `Ok(())`, ligne « port public » contenant « demande manuelle », aucun `rekeyed_psks`.
  - `an_expired_psk_on_a_narrow_link_starts_nothing` : `set_transfer_bytes(Some(NEGOTIATED_PSK_BYTE_LIMIT))` et MTU 1200 → aucune ligne « port public », état toujours `Up`, `receipt.expired`.
  - `a_wide_tunnel_still_renews_inside` : `set_tunnel_mtu(Some(1420))`, échéance forcée, identités fournies → `ctrl.renewing` devient vrai ou une ligne « dans le tunnel » apparaît (le journal de `run_renewal`) ; aucune ligne « port public ».
- [ ] **Step 2:** `scripts/wsl-cargo test -p orion-core narrow` → FAIL.
- [ ] **Step 3:** implémenter `defer_next_attempt`, l'aiguillage et `renegotiate_on_narrow_link` ; ajouter, sur `renegotiate_on_narrow_link`, la doc qui dit pourquoi l'adaptateur n'est pas démonté (kill-switch) et renvoie à la conception.
- [ ] **Step 4:** `scripts/wsl-cargo test -p orion-core` → PASS ; `scripts/wsl-cargo clippy -p orion-core --all-targets --all-features -- -D warnings` → propre ; `cargo fmt --check` → propre.
- [ ] **Step 5: commit** `feat(orion-core): renew over the public port when QUIC cannot cross the tunnel`.

### Task 4: contrat, ADR et recette

**Files:**
- Modify: `docs/specification/NEGOCIATION-DE-CLE-V5.md` (§7.6 puce « Aucun repli vers le port public », §12.3 liste « Orion renégocie également sur événement » et paragraphe « L'issue de repli pré-arbitrée »)
- Modify: `docs/adr/ADR-005-NEGOCIATION-DE-CLE.md` (nouvel amendement en fin de fichier ; renvoi depuis l'amendement du 9 octobre, phrase « Il n'existe aucun repli… »)
- Modify: `docs/testing/MANUAL-TESTING.md` (recette « S. Renouvellement sur lien étroit »)

Contenu imposé (français, charte du dépôt) :
- §7.6 : la règle reste pour un renouvellement qui **échoue** ; exception décidée **avant** toute tentative : quand la MTU appliquée à l'adaptateur est sous 1228 (gateway IPv4 dans le tunnel) ou 1248 (IPv6), le renouvellement, automatique ou manuel, est une renégociation complète sur le port public, adaptateur monté ; côté gateway, origine publique et remplacement atomique (§12.2), rien de nouveau.
- §12.3 : ajouter à la liste « échéance de 80 % sur un tunnel dont la MTU ne porte pas QUIC (§7.6) » ; dans l'issue de repli pré-arbitrée, remplacer « une déconnexion puis une reconnexion complètes » par une renégociation complète sur le port public, adaptateur gardé monté, et dire pourquoi (démonter l'adaptateur ouvrirait une fenêtre hors tunnel).
- ADR-005 : « Amendement du 6 décembre 2026 — renouvellement sur lien étroit », statut accepté, décision du responsable, 5 à 10 lignes, renvois au §7.6, au §12.3 et à la conception.
- Recette S : Orion sur un lien à 1280 (WSL2 par défaut, ou MTU abaissée sous Windows), tunnel `ml_kem` monté, « Renouveler la clé post-quantique » → journal « port public … (1200) … (1228 requis) », retour à `Up`, PSK égal des deux côtés (`sudo wg show helios0 preshared-keys` côté gateway), adaptateur jamais démonté ; puis lien à 1500 → renouvellement dans le tunnel comme avant.

- [ ] **Step 1:** écrire les trois modifications.
- [ ] **Step 2:** vérifier que les ancres internes citées existent (`#76-renouvellement-dans-le-tunnel`, `#123-politique-de-renouvellement`) : `grep -n '^### 7.6\|^### 12.3' docs/specification/NEGOCIATION-DE-CLE-V5.md`.
- [ ] **Step 3: commit** `docs(protocol): renew over the public port when the tunnel MTU cannot carry QUIC`.

### Task 5: régression complète

- [ ] **Step 1:** `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 bash scripts/regression.sh` → verdict final vert. En cas d'échec, corriger dans la tâche fautive et recommencer.
- [ ] **Step 2:** consigner dans le compte rendu ce qui n'a pas tourné (Windows natif, recette S sur cible).
