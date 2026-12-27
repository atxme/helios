# Sécurité et dette suivie

Ce document complète les ADR et la stratégie de test. Il ne remplace pas un
audit externe.

## Contrôles automatisés

- RustSec via `cargo audit` ; toute vulnérabilité fait échouer la CI, sauf
  un avis accepté par le responsable (« Avis acceptés » ci-dessous) ;
- politique des dépendances via `cargo deny check` (`deny.toml`, workspace
  principal et `fuzz/`, en CI et dans `scripts/regression.sh`) : crates
  retirées (yanked), dépendances directes non maintenues ou unsound, licences
  hors liste, sources autres que crates.io et versions joker (`*`) font
  échouer la campagne ;
- `npm audit --audit-level=moderate` sur les deux interfaces ;
- Clippy/tests avec toutes les features ;
- tests adversariaux de signature, TPM, API, CSP, IPC, secrets et fail-closed ;
- lockfiles obligatoires (`Cargo.lock`, `package-lock.json`).

Le 2026-07-19, l’audit a conduit aux mises à jour suivantes :

- `quick-xml 0.39.4` → `0.41.0` via `plist 1.10.0`, corrigeant
  RUSTSEC-2026-0194 et RUSTSEC-2026-0195 ;
- `quinn-proto 0.11.14` → `0.11.15`, corrigeant RUSTSEC-2026-0185 ;
- `anyhow 1.0.102` → `1.0.103`, corrigeant RUSTSEC-2026-0190.

## Avis informatifs non résolus

Le chemin Linux de Tauri dépend encore de bindings GTK3 0.18 non maintenus et
de `glib 0.18`, concerné par RUSTSEC-2024-0429 sur
`VariantStrIter`. Ces dépendances sont transitives de Tauri/WebKitGTK ; le code
Helios/Orion n’utilise pas directement `VariantStrIter`.

Mesures :

- conserver les versions Tauri verrouillées et surveiller chaque mise à jour ;
- ne pas ignorer ces avis dans la sortie CI ;
- valider prioritairement le package Windows, cible principale d’Orion ;
- migrer dès que Tauri/Wry fournit un chemin Linux sans ces bindings ;
- ne jamais présenter `cargo audit` vert comme l’absence de dette : son succès
  signifie « aucune vulnérabilité bloquante », les warnings restent visibles.

Les avis `unmaintained` de `paste`, `proc-macro-error` et `unic-*` sont également
transitifs. Ils restent surveillés par la même campagne.

## Avis acceptés

Un avis accepté est ignoré nommément par `.cargo/audit.toml` et par `deny.toml`,
qui donnent sa raison. Chacun a son écart dans
[ECARTS](../engineering/ECARTS.md), levé dès que la condition est remplie.

- **RUSTSEC-2026-0724** (`zbus` 5.19, gravité moyenne), ECA-75, accepté le
  2026-12-27. Un message D-Bus portant un champ d'en-tête inconnu fait cesser
  la lecture de la connexion ; avant `zbus` 6.0, un drapeau inconnu suffit
  aussi, quel que soit le bus. Seul `tauri-plugin-single-instance`, épinglé en
  2.5.2, le tire, pour Orion sous Linux, et aucune de ses versions publiées,
  jusqu'à 2.5.5 et 3.0.0-alpha.3, ne passe à `zbus` 6.9, qui corrige l'avis.
  Un programme de la session de l'utilisateur peut couper Orion du bus : un
  profil ouvert pendant qu'Orion tourne ne lui parvient plus, et une relance ne
  ramène plus sa fenêtre et reste probablement bloquée. Le tunnel n'en dépend
  pas. À lever dès qu'une version stable
  du plugin passe à `zbus` 6.9 ou plus.

## Licences

`deny.toml` n'admet que des licences permissives, avec une seule exception :
`rustables` et `rustables-macros` (copie vendorisée dans `vendor/rustables`),
sous **GPL-3.0-or-later**. Ils forment le backend Netlink de helios-firewall,
activé par la feature `netlink` du `heliosd` de production. Le code Helios est
publié sous MIT OR Apache-2.0 ; un binaire `heliosd` distribué avec `netlink`
intègre du code GPL-3.0.

Décision (2026-12) : rustables est conservé. `heliosd` ne tourne que sur les
passerelles de l'exploitant et n'est pas distribué à des tiers ; la GPL-3.0
(qui n'est pas l'AGPL) n'impose rien dans ce cas. Si `heliosd` venait à être
livré à un tiers, il faudrait lui fournir le source complet du binaire et le
texte de la licence, à requalifier à ce moment-là. Cette lecture ne vaut pas
validation juridique.

La GPL reste confinée à `heliosd` : `deny.toml` bannit `rustables` partout
ailleurs que sous `helios-firewall` (et `rustables-macros` ailleurs que sous
`rustables`). Une autre crate, Orion notamment, qui en dépendrait ferait
échouer `cargo deny`.

## Fournisseur cryptographique

AWS-LC est le seul fournisseur, en une seule version
([ADR-009](../adr/ADR-009-FOURNISSEUR-CRYPTOGRAPHIQUE.md)). `deny.toml` refuse une
seconde version et toute autre bibliothèque cryptographique qu'il nomme, hors des
exceptions de l'ADR.

## Surface réseau

L’API Helios est filtrée sur l’interface WireGuard d’administration. Les
mutations exigent du JSON et aucun CORS permissif n’est publié. Les lectures
réseau sont expurgées des clés privées et PSK. L’identité réseau est résolue
depuis l’adresse source réelle de la connexion vers l’unique VIP IPv4 `/32`
d’un pair configuré ; aucun en-tête de proxy ne sert d’autorité. Les routes
d’administration exigent le drapeau `admin` de ce pair et, pour les requêtes
de navigateur portant `Origin`, une origine correspondant exactement à `Host`.
Un pair non administrateur n’accède qu’aux routes ouvertes aux pairs
authentifiés. Une source inconnue ou une VIP ambiguë est refusée
([`auth.rs`](../../crates/helios-api/src/auth.rs)).

## Secrets et racines de confiance

- les clés privées éditeur restent hors gateway ;
- les releases refusent tout trousseau marqué `development` ;
- les clés WireGuard/PSK ne doivent apparaître ni dans `Debug`, ni dans les
  réponses GET, ni dans les logs ;
- les profils Orion sont persistés dans un coffre HVLT chiffré : sous Windows,
  la clé racine est protégée par le TPM puis DPAPI utilisateur. Le mode dégradé
  explicite `danger_allow_software_keystore` utilise DPAPI seul. Hors Windows,
  le stockage protégé est refusé. La migration du fichier hérité en clair ne
  protège pas ses anciennes copies ; la rotation des clés concernées est recommandée
  ([ADR-006](../adr/ADR-006-SECRETS-AU-REPOS.md)) ;
- le compteur anti-rejeu de récupération n’est pas arbitré : le lot 3 de
  l’ADR-002 demeure bloqué.

## Signalement

Ne pas ouvrir publiquement un ticket contenant un secret, une clé ou un exploit
non corrigé. Fournir au mainteneur : version/commit, plateforme, préconditions,
impact, reproduction minimale et proposition de test de non-régression.
