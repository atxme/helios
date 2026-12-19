# Revue D-56 (B61) — commit 19c7dca0 sur 95f92d19

Relecteur : Sonnet distinct. Sans cargo. Lecture seule.

## Verdicts

- **Conformité au contrat : ❌ partielle.** Le chemin de négociation (`commit_negotiated_slot`) est conforme à V5 §11.2 et §13 étape 8. Deux écarts : le renouvellement (`slot_renewal.rs`) lit toujours sa référence avant la pose, ce que le texte exclut en toutes lettres ; et `DryRunBackend` ne peut plus confirmer (régression).
- **Qualité : à corriger avant fusion** (1 Critique, 3 Importants, 4 Mineurs).

## 1. Conformité

- `Unknown` échoue fermé : `negotiation.rs:686` retourne `false` avant toute attente. Le message d'erreur est celui de la preuve absente (même `bail!`). Conforme.
- `Never` admet le premier handshake non nul (`negotiation.rs:~693`), `At(t)` exige `observed > t`. Conforme.
- Ordre : `up` (pose), lecture `handshake_reference()` (l. ~626), `Pose::now()`, attente. Conforme à « une fois le pair fixé avec le candidat posé, avant d'attendre ». Le commentaire remplacé est exact.
- Implémentations de `VpnBackend` : réelles = `WireGuardBackend` (surcharge, `peer_key` None donne `Unknown`, pair absent ou epoch donne `Never`) et `DryRunBackend` (défaut). Test : `PinnedPeerBackend` (surcharge), `RefusingDownBackend`, `OrderedBackend`, `EndpointRecorder`, `ClientDataPlane` de heliosd (défaut). Aucun backend réel ne transforme un inconnu en `Never` aujourd'hui : le seul qui peut ignorer son pair (`WireGuardBackend`) surcharge. Le défaut `None` donne `Never` est toutefois un piège latent (voir M-1). Le contrat n'est pas rouvert aujourd'hui.
- Windows : `wireguard.rs` n'a pas de `cfg(windows)` dans les lignes touchées ; la lecture passe par `read_interface_data` commun. Non vérifiable ici.

## 2. Les trois préoccupations

### (a) Fenêtre `up` vers lecture — plus probable que dit, Important

Faits dans le code :
- `WireGuardBackend::up` appelle `configure_interface` sur l'interface existante ou neuve. Dans `defguard_wireguard_rs` 0.12.6 (`host.rs:71`, `wgapi_linux.rs:70-76`) le host est posé avec `replace_peers=true` : le pair est recréé, sa session et son horodatage sont effacés. Le pair est reconstruit avec `persistent_keepalive_interval` (`wireguard.rs:229`), et sur le noyau Linux la pose d'un keepalive sur une interface montée déclenche aussitôt un envoi, donc une initiation de handshake sans trafic (comportement du module noyau à confirmer sur cible, non lu ici).
- Après le `set_host`, `up` fait encore `configure_peer_routing`, `observe_capture` (lecture complète de l'interface), `decide` et `apply_dns` (`api.set_dns`, qui sur Linux lance un résolveur externe), puis émet des événements, avant de rendre la main (`wireguard.rs:1025-1085`). Seulement ensuite vient la lecture de la référence.
- Un handshake terminé dans cet intervalle devient la référence `At(T)` ; la preuve exige alors strictement mieux. WireGuard ne renégocie que sur envoi après `REKEY_AFTER_TIME` (120 s) alors que `DEFAULT_CONFIRMATION_TIMEOUT` vaut 45 s (`heliosd/src/key_negotiation/protocol.rs:588-594`) : la tentative échoue à 45 s (échec fermé, la gateway annule le candidat). Chaque nouvelle tentative rappelle `up`, recrée le pair et rejoue la course.
- Probabilité : le rapport écrit « ordonnancement très défavorable » et « quelques microsecondes ». Ce n'est pas ce que le code montre : l'intervalle est de plusieurs millisecondes à quelques dizaines (DNS, netlink), face à un RTT de 1 ms ou moins sur le laboratoire, le banc `netns-bench` ou une gateway du même site. Sur ces cibles la course est probablement gagnée par le handshake, donc le chemin nominal échouerait de façon systématique. Sur un lien WAN (RTT 20-100 ms) elle est perdue le plus souvent par le handshake. À mesurer avec `scripts/netns-bench.sh` avant fusion.
- Lire avant `up` serait-il infondé ? Réfutation partielle de l'argument du « vieux handshake tardif » : comme `up` recrée le pair, une réponse en vol faite avec l'ancien PSK tombe sur un état détruit et ne peut pas produire de handshake après la pose. Lire avant `up` n'est donc pas faux pour cette raison. Il l'est pour une autre : sur un processus neuf `peer_key` est inconnu avant `up` (c'est le défaut B46), et le contrat (§11.2) impose le pair fixé avec le candidat. La lecture après `up` reste obligatoire.
- Conception qui supprime la fenêtre, restant dans le contrat : après `replace_peers` le pair est neuf, sa référence est `Never` par construction. `WireGuardBackend::up` peut donc fixer cette référence lui-même, juste après `configure_interface` et avant le routage et le DNS, la mémoriser (compteur ou drapeau lu une fois) et la rendre à la première lecture qui suit la pose, par exemple via une méthode `reference_at_pose()` du trait dont le défaut est `handshake_reference()`. Un handshake terminé pendant le DNS est alors vu comme postérieur à `Never`. Alternative plus petite : déplacer `apply_dns` et `observe_capture` après la lecture n'est pas possible (ils sont dans `up`). Si le propriétaire préfère ne rien changer, documenter la fenêtre au contrat comme faux négatif admis (rollback sûr), mais la probabilité ci-dessus rend cela peu satisfaisant.
- Gravité sur le chemin nominal : Important (échec fermé, pas de faille de sécurité, mais vivacité nulle sur gateway proche).

### (b) DryRunBackend ne confirme plus — Critique

- `DryRunBackend::up` appelle `handshake_now()` (`dryrun.rs:303`) avant de rendre la main ; la lecture de référence suivante voit `At(T)` et aucun handshake strictement postérieur n'arrive jamais (`rekey_peer` en produit un, pas `up`). Toute négociation complète sur ce backend échoue à la preuve.
- Atteignable : `default_backend()` retourne le dry-run sans la feature `wireguard` (`backend/mod.rs:190-191`), d'où `orion` construit sans `--features wireguard` sous Linux/WSL2/macOS, et `orion --headless --dry-run` (`headless.rs:49,151`, refusé seulement sous Windows, `main.rs:~70` compile_error). AGENTS.md ne l'interdit qu'hors mode de développement ; les campagnes d'essai Linux et les gateways `--dev` s'en servent.
- Les tests passent parce qu'aucun ne boucle la négociation sur le dry-run (rapport, point 2) : à vérifier aussi `orion-engine` (`service/connection/tests.rs`, `headless_tests.rs`) si l'un lance une négociation réelle ; je n'ai pas pu exécuter.
- Plus petit correctif : dans `DryRunBackend`, `up` mémorise la valeur du créneau avant `handshake_now()` dans un champ `pose_reference: Mutex<Option<Option<SystemTime>>>` ; `handshake_reference()` (surcharge) rend cette valeur une seule fois (`take()`), `Never` si la valeur était `None`, sinon `At`, puis lit le créneau. `last_handshake` et `last_handshake_age` restent inchangés, donc le contrôleur promeut toujours en `Up`. Ajouter un test dry-run : `up` puis `pose_and_await_proof` aboutit. Alternative : `hold_handshakes` existe déjà pour les tests, mais elle est `cfg(test)`.

### (c) `slot_renewal.rs` — dans le périmètre du texte du contrat : écart, Important

- Le contrat dit en toutes lettres : « Un pair déjà fixé avec l'ancien PSK (renouvellement) ne suffit pas » et exige la lecture après la pose du candidat. `slot_renewal.rs:182-187` lit toujours avant `rekey_peer`, donc pair épinglé avec l'ancien PSK. Le commit ne suit donc le contrat qu'à moitié, et la rationale de la fiche D-56 (« corriger Orion ») vise précisément ce motif.
- Soundness réelle : le risque décrit au rapport (handshake de l'ancien PSK entre la lecture et la ré-inscription) est en fait neutralisé par `rekey_peer` : le pair est retiré puis rajouté (`wireguard.rs:1151-1158`), son horodatage est remis à zéro, et la lecture suivante ne peut contenir qu'un handshake du candidat. Mais le contrat ne dit pas cet argument ; il impose l'ordre.
- Mettre le renouvellement dans l'ordre du contrat rouvre la fenêtre de (a) (`rekey_peer` redémarre un handshake aussitôt, comportement documenté `wireguard.rs:~1146`). Il faut donc soit le correctif de (a), soit amender le contrat (§11.2 renouvellement : la lecture avant `rekey_peer` est admise parce que la ré-inscription réinitialise l'horodatage). C'est une décision à remonter, pas à régler en silence ; dans tous les cas le rapport doit dire que le renouvellement n'est pas aligné.

## 3. Tests

- `a_prior_handshake_on_an_up_interface_does_not_prove_the_pose` : reproduit B46 (pair non épinglé avant `up`, handshake antérieur). Avant : accepté ; après : refusé. Réserve : il passe aussi parce qu'aucun handshake plus récent n'arrive, donc il ne distingue pas `Unknown` de « référence valide sans nouveau handshake » ; correct mais plus faible que son titre.
- `an_unknown_reference_fails_the_proof` (`negotiation/tests.rs:361`) : ne teste pas ce qu'il annonce. Avec `refuse_pin`, `handshake_reference` rend `Unknown` à chaque appel (retour avant le compteur), donc le handshake candidat n'apparaît jamais, y compris pendant l'attente. La garde `reference == Unknown` de `negotiation.rs:686` peut être supprimée sans qu'aucun test ne casse. Important : ajouter un test direct de `wait_for_new_handshake(Unknown)` avec un backend qui rend `At` (le `DryRunBackend` de `backend/tests.rs` suffit).
- (c) et (d) : significatifs. (c) passe par la promotion au deuxième appel ; (d) vérifie bien `> T`.
- Les tests existants adaptés (`backend/tests.rs`) sont corrects.

## 4. Hygiène

- Aucun changement sans rapport ; anglais ; pas de `TODO` ; `heliosd` non modifié (aucun fichier de `crates/heliosd` dans le diff).
- Le trailer du commit est `Claude Haiku 5.5 <noreply@anthropic.com>` alors que le brief demande `Claude <noreply@anthropic.com>`.
- Risque non couvert côté heliosd : `ClientDataPlane` (`heliosd/src/key_negotiation/tests/interop.rs:123-135`) signale `polled_stale_handshake` quand l'adaptateur est monté, en comptant sur « la lecture de référence avant la pose n'est pas le signal ». La référence est maintenant lue après `up` : la lecture de référence devient le signal. Probablement bénin (le test bascule `fresh_handshake` ensuite), mais le rapport ne dit pas que ce test heliosd a été exécuté. À lancer : `-p heliosd interop`.

## Constats

### Critique
- C-1 `crates/orion-core/src/backend/dryrun.rs:303` : `up` enregistre le handshake avant la lecture de référence, aucune négociation en dry-run ne confirme (Orion sans feature `wireguard`, `--headless --dry-run`). Correctif : voir (b), pose-référence mémorisée dans le dry-run, plus un test de bout en bout `up` puis preuve.

### Important
- I-1 `crates/orion-core/src/backend/wireguard.rs:~1025-1085`, `negotiation.rs:~626` : fenêtre `up` vers lecture de plusieurs ms (netlink, DNS) face à un RTT de 1 ms ; sur gateway proche la preuve échoue systématiquement à 45 s. Correctif : capturer la référence (`Never`, pair recréé) dans `up` juste après `configure_interface`, la rendre une fois ; ou amender le contrat. Mesurer sur `netns-bench`.
- I-2 `crates/orion-core/src/backend/slot_renewal.rs:182-187` : lecture avant `rekey_peer`, contraire au texte « un pair déjà fixé avec l'ancien PSK ne suffit pas ». Correctif : aligner après décision sur I-1, ou amender le contrat en disant que la ré-inscription remet l'horodatage à zéro. Corriger aussi l'affirmation du rapport (point 3) : le handshake de l'ancien PSK n'est pas observable après `rekey_peer`.
- I-3 `crates/orion-core/src/backend/negotiation/tests.rs:361` : `an_unknown_reference_fails_the_proof` ne couvre pas la garde `Unknown` (jamais d'`At` servi). Correctif : test direct sur `wait_for_new_handshake`, ou backend qui rend `Unknown` puis `At`.

### Mineur
- M-1 `crates/orion-core/src/backend/mod.rs:154` : le défaut de `handshake_reference` (`None` donne `Never`) rouvrirait le trou pour un futur backend qui ne sait pas son pair. Rendre la méthode requise, quitte à modifier `interop.rs` de heliosd (à trancher, hors périmètre sinon), ou documenter dans le trait « surcharger si le backend peut ignorer son pair ».
- M-2 `crates/orion-core/src/backend/negotiation/tests.rs:288` : titre et doc du test (a) plus forts que ce qu'il prouve (voir 3).
- M-3 Trailer de commit `Claude Haiku 5.5` contre le brief.
- M-4 Exécuter `cargo test -p heliosd` (interop) : le rapport ne le mentionne pas.
