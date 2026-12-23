# B62 (`FIX-03`) — Revue du classement (D-57 à D-59, D-61, D-63 à D-72)

- Relecteur : Claude Sonnet 5.6, distinct de l'auteur du classement. Date : 2026-12-23.
- Base : `83082324`. `crates/` est identique sur `main` et sur la branche dédiée (`git diff --quiet main HEAD -- crates`) : toutes les corrections peuvent partir de `main` (`DEC-22`).
- Constats par lecture ; rien compilé ni exécuté. `V5` = contrat, `H` = `crates/heliosd/src`, `A` = `crates/aether/src/key_negotiation`, `S` = `crates/aether-key-negotiation/src`, `O` = `crates/orion-core/src`.

## Décisions

| Fiche | Classement proposé | Décision | Motif |
| --- | --- | --- | --- |
| D-57 cas 1 | `code+contrat` | validé, réserves | écart réel, fermable sans le cas 2 |
| D-57 cas 2 | escalade | escalade requise | modifie « the existing adoption path » |
| D-58 | `code` | validé | §12.4 clair, le code compte le saut d'horloge |
| D-59 | `contrat` | validé, réserves | le texte promet plus que le code, sans perte d'exigence vérifiable |
| D-61 | `code` (test) | validé | le test actuel n'atteint pas la gateway |
| D-63 | `code` | validé, réserves | échec ouvert confirmé ; disponibilité à annoncer |
| D-64 | `code+contrat` | validé, réserves | périmètre plus large que la fiche |
| D-65 | `code` | **refusé : escalade requise** | des gestes opérateur pris en charge émettent au-delà de 825 jours |
| D-66 | escalade | escalade requise | deux lectures du contrat |
| D-67 | `code` | validé, réserves | écart réel, préalable de D-60 |
| D-68 | `code+contrat` | validé | reçu perdu sur annulation |
| D-69 | `code` | validé, réserves | « bornée à deux secondes » non tenu sur blocage synchrone |
| D-70 | escalade | escalade requise | modifie une borne annoncée |
| D-71 | `code` (tests) | validé | test incapable d'échouer, chemin réel non exécuté |
| D-72 | à classer | proposition ci-dessous | |

## Lecture de l'escalade (« touche » lu « modifie ou relâche »)

`METHODE.md` écrit « touche un invariant ». La lecture de Fable restreint la règle, et seul le responsable peut le faire ; la question (PASSE §3.2) est sans réponse. Je l'accepte pour ce lot à titre provisoire, parce que la consigne de `DEC-22` (« choisir ce qui est le plus sécurisé, faire la correction, fusionner ») couvre une correction qui fait respecter un invariant, avec une seule option nettement plus sûre, sans effet sur le fil ni la compatibilité. Conditions : la fiche nomme l'invariant touché (D-57, D-63, D-64, D-67, D-68, D-69) ; la remise le signale au responsable ; D-10 et D-17 montrent que la lecture s'étire facilement (R1, I-5). Si le responsable la refuse, ces fiches passent en `escalade`.

## Détail et réserves

**D-57 cas 1.** Confirmé : `InstallPskRequest` ne porte ni génération ni époque (`H/key_negotiation/transaction.rs:672`, `:709`) ; `install_peer_psk` retrouve le pair par sa seule clé (`H/orchestrator/data_plane.rs:299-305`, écriture `:341`) ; commandes et PSK sont deux branches d'un même `select!` (`H/orchestrator/mod.rs:315-345`). Contraire à V5 §11.1 (`:1658-1661`) et à « Removal clears the data plane ».
La séparation des deux cas est saine : si C est construite après l'application de B, elle ne porte aucun PSK de A, et seule la pose tardive peut en remettre un. Le cas 1 ferme donc un écart sans dépendre du cas 2, mais **pas l'invariant** : la fiche ne doit pas être close, et le contrat ne doit pas promettre « aucun PSK de l'ancienne admission » tant que le cas 2 est ouvert.
Réserves : (a) l'époque est relevée à la réservation, sous le verrou `transactions`, jamais à l'envoi (sinon une restauration porte l'époque neuve) ; (b) il y a un autre émetteur, `crates/helios-api/src/provision.rs:162` ; (c) le test construit C sans secret runtime, sinon il échoue à cause du cas 2 ; (d) non couvert, à vérifier : retrait et réadmission fondus en une seule publication, que `dropped_peers` ne voit pas.

**D-58.** Confirmé : `handshake_age` lit `SystemTime::now()` et le borne par `age = max(monotone, mural)` (`transaction.rs:217-225`, `:262-267`), contre V5 §12.4 `:2275-2279`. L'option min est aussi la plus sûre pour le secret : récupérer à tort vide le slot, et le pair reste joignable sans PSK (question 6 de PASSE §3). Exiger : le temps monotone court depuis le dernier **changement** vu (pas depuis `age`) ; la durée de vie garde son `max` ; le paramètre `wall` sert au calcul pour rendre le test possible ; le test de D-16 après rollback reste vert. Retard accepté après mise en veille : 300 s de marche au plus.

**D-59.** Confirmé : seule la mémoire est restaurée (`data_plane.rs:386-398`), la réécriture vient d'`abandon` (`transaction.rs:893`). Le texte visé est V5 §11.3 `:1810-1811`. Réserve : la compensation décrite vaut pour la pose d'un candidat ; dire aussi ce qu'il advient d'un `release` ou d'une récupération dont l'écriture échoue (slot inchangé, nouvelle tentative). À vérifier : après un double échec, la mémoire porte le candidat et un rechargement pourrait le reposer (R4, non vérifié).

**D-61.** Confirmé : refus local (`S/client.rs:255-262`), l'assertion `Protocol` passe sans gateway (`S/tests/transport.rs:222-258`). Le test neuf attend `rejected` venu de la gateway et `confirmed` faux.

**D-63.** Confirmé : toute erreur d'`open_registry` donne `None` (`H/daemon.rs:301-312`), puis repli sur l'épingle (`transaction.rs:515-518`), contre ROTATION §10.2. Il faut trois états (absent, lisible, illisible), pas deux. Le démon doit continuer à démarrer (kill-switch) ; le `release` doit avoir un sort écrit (`protocol.rs:819-834` a le même repli). `load` échoue aussi quand la **migration** d'un registre ancien ne peut pas être écrite (`crates/helios-provisioning/src/certificates/persistence.rs:66-72`).

**D-64.** Confirmé : `protocol` après consommation du challenge (`S/server.rs:509-520`). La fiche oublie d'autres chemins : les erreurs de `prepare_key_material` (`S/server.rs:59-122`, renvoyées par `protocol.rs:337-360`), dont une clé ML-KEM non canonique que V5 §4.2 (`:655-660`) veut `rejected` ; `unix_time_now` en `protocol` (`protocol.rs:81`). Le contrat à corriger ne se limite pas à §5.3 contre §13 : §5.2 (`:877`) et §4.5 (`:833-836`) **exigent** `protocol` pour le `release` QUIC historique, après mTLS. Garder cette exception et la dire. Pas d'escalade : mêmes codes, même format.

**D-65, refus du classement `code`.** L'écart de vérification existe (`A/messages.rs:78-88`, contre V5 §3.4 `:554`). Mais la prémisse « appliquée à l'émission » n'est pas vérifiée pour les feuilles PQ : les `825` trouvés portent sur des certificats TLS X.509 (`H/key_negotiation/candidate.rs:159`, `identity.rs:662`). La validité des feuilles d'enrôlement va jusqu'à **1825 jours** (`apps/orion/src-tauri/src/operator/mod.rs:135-141`), et un renouvellement de gateway jusqu'à **3650** (`crates/astra-operator/src/operations/gateway_identity.rs:85`, `:760`). Les valeurs par défaut (365, 90) restent sous la borne. Un refus à la réception peut donc couper un parc déployé. Proposition : (a) borner l'émission à 825 jours, `code`, sans escalade ; (b) refuser à la vérification, **escalade**, après inventaire des feuilles. `not_after == not_before` : le code est plus strict ; aligner le texte, ne pas relâcher le code.

**D-66.** Confirmé : branche auto-signée sur `issuer == subject` (`A/messages.rs:354-360`, `O/config.rs:371-374`), contre V5 §3.4 `:534` ; ROTATION `:54` l'admet jusqu'à la bascule.

**D-67.** Confirmé : `decode_key` fait `trim()` (`crates/aether/src/wg.rs:92-95`), contre V5 `:608-610`. Réserves : ne pas durcir `validate_key` globalement (admission, `network.toml`, IPAM l'emploient) ; la règle est dans la négociation. D'après la lecture, une clé entourée d'espaces échoue déjà aux comparaisons textuelles (`S/server.rs:523`, `protocol.rs:97`) : risque de compatibilité faible, non nul côté profil Orion (`O/enrollment.rs:503` tolère les espaces).

**D-68.** Confirmé : reçu retiré de `installed` puis déplacé dans la tâche (`O/backend/controller.rs:589-601`, `:630`). Le créneau « à libérer » doit rester distinct d'`installed` (lu ailleurs pour le renouvellement) ; aucun envoi hors tunnel.

**D-69.** Confirmé par `timeout` autour d'`attempt_release` (`O/key_negotiation.rs:1308-1321`). Réserve sérieuse : une tâche abandonnée ne doit pas poster après le démontage, sinon le `release` part en clair hors tunnel (le client `reqwest` n'est pas lié à l'interface, `:1379-1396`). Annuler la tâche (`abort`), revérifier la route avant l'envoi, tester. La borne suppose un runtime à plusieurs fils.

**D-70.** Escalade : texte à V5 §13 étape 7. Effet de disponibilité seul.

**D-72, proposition.** (1) D-16 : `code+contrat`. `reclaim_restored` s'exécute dans l'appelant annulable (`transaction.rs:893-894`), hors de la tâche de `write_then_record` : l'y déplacer (code) ; préciser au §11.1 `:1671-1676` que, sans lecture, seule la durée de vie s'applique tout de suite (on ne peut pas exiger l'inobservable, et ne pas vider un slot sur une lecture en échec). (2) D-17 M-3 (`Empty` au lieu de `Revoked`) : traiter avec D-57 ; non analysé. (3) test de réadmission et câblage de `retire_removed` : `code` (test), dans le lot D-57.

## Risques de compatibilité

1. **D-65** : feuilles de plus de 825 jours émises par l'interface prise en charge. Bloquant sans accord.
2. **D-63** : une gateway au registre corrompu, aux droits faux ou à migration non inscriptible sert aujourd'hui sur les épingles ; après correction, plus aucune négociation. Voulu, à annoncer.
3. **D-64** : un pair qui recevait `protocol` recevra `rejected` ; Orion essaiera alors l'autre paire (`O/key_negotiation.rs:905`), avec un message moins précis.
4. **D-67** : profil ou `network.toml` édité à la main avec espaces ; faible (voir ci-dessus).
5. D-57, D-58, D-59, D-61, D-68, D-69, D-71 : aucun effet sur un `network.toml`, un certificat ou un profil existant, d'après la lecture.

## Fichiers communs et ordre

En série : `transaction.rs` (D-57, D-58, D-72, D-63) ; `protocol.rs` (D-57, D-63, D-64) ; `daemon.rs` (D-57, D-63) ; `A/messages.rs` (D-65, D-66, D-67) ; `S/server.rs` et ses tests (D-64, D-61) ; `O/key_negotiation.rs` (D-69, D-71) ; `O/backend/controller.rs` et ses tests (D-68, D-71) ; le contrat (D-57, D-59, D-64, D-65, D-67, D-68, D-72). Chaque correction décale des ancres des livrables formels : les recaler après le lot.

Ordre par gravité de sécurité : D-63 ; D-57 cas 1 (avec D-72 test) ; D-67 ; D-58 puis D-72 D-16 ; D-65 (a) ; D-68 ; D-69 ; D-64 puis D-61 ; D-59 ; D-71. En attente du responsable : D-66, D-57 cas 2, D-65 (b), D-70.

## Non vérifié

- Aucun test, aucune compilation, aucun essai sur cible ; pas de Windows.
- Parc déployé : durées des certificats, clés des profils et de `network.toml`.
- Comparaisons de clés côté client Orion à l'étape 3 ; émission PQ par le registre Astra et la récupération, au-delà des constantes lues.
- Horloge de `last_handshake` dans le noyau (D-58) ; faisabilité du test d'équivalence `headless` (D-71).
- ADR-005 lue par passages ; `IFC-11.c6` et les livrables formels non relus.
- D-64 : le type d'erreur sur le fil des chemins de `prepare` est déduit de la lecture de `protocol.rs:337-360`.
