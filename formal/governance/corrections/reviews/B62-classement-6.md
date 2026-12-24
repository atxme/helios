# B62 : relecture du classement de D-108 (5) et de D-110 à D-115

Date : 2026-12-24. Classement proposé par Fable, relu par un agent distinct en lecture seule sur
`main` `fdbebd87` (rien compilé ni exécuté). Chemins sous `crates/`.

| Fiche | Classement proposé | Verdict | Disposition retenue |
|---|---|---|---|
| D-108 (5) | `code` | confirmé avec conditions | `code` |
| D-110 | `code` (clé aléatoire) | confirmé avec conditions | `code`, sans escalade |
| D-111 | `code+contrat` (responsable) | confirmé avec conditions | inchangée, fiche à compléter |
| D-112 | `code+contrat` (responsable) | confirmé avec conditions | inchangée, fiche à compléter |
| D-113 | `code` (comparer l'empreinte) | confirmé avec conditions | `code` |
| D-114 | `code` (`up` après le reçu) | confirmé avec conditions | `code`, critère à changer |
| D-115 | `contrat` | à reclasser | `code` |

## Conditions et corrections

- **D-108 (5).** Vrai : `validate()` (`aether/src/config.rs:1724`, pairs en `:1539`) ne contrôle pas `preshared_key` ; `validate_static_psk`
  (`aether/src/key_negotiation/derivation.rs:94`) n'est appelé qu'au calcul de l'engagement (`:125`) ; `adopt_from_config`
  (`heliosd/src/static_psk.rs:555-575`) scelle sans contrôle. Le noyau refuse à la pose (`helios-wireguard/src/kernel.rs:125-134`). Contrôler aussi la
  table scellée. V5 §9.1 veut base64 : pour le PSK, ne pas reprendre la tolérance hexadécimale du (4) ; un PSK hexadécimal posé aujourd'hui serait
  refusé, à dire au responsable.
- **D-110.** `rekey_peer` sait remplacer le PSK (`orion-core/src/backend/wireguard.rs:1197-1232` ; Windows `:344`) ; l'échéance n'efface que le reçu
  (`controller.rs:950-952`). Effet : le tunnel tombe à l'échéance, puis §12.5 renégocie. Si Orion échoit avant la gateway (saut d'horloge, octets), on
  perd au plus le temps jusqu'au handshake suivant. §12.2, SRS-PSK-053 et SRS-SEC-009 demandent l'effacement, l'adaptateur reste : option la plus sûre
  (DEC-22), à signaler sans attendre. Conditions : (a) ne pas écraser un candidat d'une négociation ou d'un renouvellement en cours (`rekey_peer`
  réécrit aussi la référence de pose) ; (b) aucune restauration ne remet ensuite l'ancien PSK (`controller.rs:1132`, `:1158` en garde une copie) ; (c)
  échec de `rekey_peer` : réessayer, malgré `receipt.expired` ; (d) `release` ultérieur impossible dans un tunnel mort, borné à 2 s ; (e) journal
  exact ; (f) retirer la « Limite connue » de V5 §12.2 et mettre ECA-31 à jour.
- **D-113.** Constat confirmé (`aether/src/config.rs:579`, présence seule). Fenêtre : fichier publié, configuration courante pas encore appliquée.
  **Ne pas comparer à l'empreinte qui négocie** : avec un registre, c'est la feuille renouvelée (`transaction.rs:540-545`), alors que le fichier garde
  l'épingle d'admission ; tout client renouvelé serait refusé. Comparer les épingles du fichier à celles du pair tel que la relecture de confiance l'a
  vu (`protocol.rs:956-968`), prises avant toute application concurrente, avec la même normalisation. Refus légitime restant : épingle changée par
  l'opérateur, voulu (DEC-23 (3)). Limite : si le plancher n'a pas à monter, le fichier n'est pas lu (`transaction.rs:1304-1311`). V5 §11.2 le permet,
  SRS-PSK-057 est inconditionnel : le dire.
- **D-114.** Confirmé (`controller.rs:806`). **« Après le reçu » bloquerait `static_psk`**, qui n'en a jamais (`negotiation.rs:336`). Critère : pas de
  promotion tant qu'une négociation est en cours et son commit non vérifié (drapeau levé par garde, abandon compris). Après (`Up`, silence) puis
  retour du handshake, la promotion doit rester. PSK statique au profil et WireGuard nu : inchangés. Interface : `connecting` quelques secondes de
  plus ; chaque négociation finit par `Up` ou `Failed`. Le bras (`Failed`, reçu) (`:814`) ne doit pas valoir pour un reçu échu ; le reçu repointé sans
  commit vérifié (§11.5) reste à trancher face à SRS-PSK-059. Le backend simulé émet `Up` dès la pose (`dryrun.rs:338`) : l'essai doit l'en empêcher,
  sinon il ne prouve rien.
- **D-115.** ROTATION §4.2 est clair : octets identiques, rejeu idempotent. Le code emploie `require_next_generation`
  (`aether/src/certificates/revocation.rs:190`). **Effets nuisibles, lus** : (1) après une réponse perdue, le rejeu demandé par Astra
  (`astra/src/service.rs:1110-1142`) est refusé par la gateway, qui ne lit pas l'état avant : erreur à chaque essai, approbation jamais consommée ;
  l'outil opérateur peut croire à un échec jusqu'à sa relecture de l'état. SDD ne couvre que le balayage (`daemon.rs:450`). (2) Astra ressert les
  révocations à chaque manifeste (`distribution.rs:302-312`) et Orion rejette alors tout le lot (`orion-core/src/certificates.rs:452-485`). Accepter
  sans effet le même objet signé, signature vérifiée, n'affaiblit rien : pas d'escalade, mais le dire au responsable (il proposait l'exception).
  Autres octets ou compteur inférieur : refus inchangé. Si mémoriser l'objet côté gateway exige un nouveau format sur disque : escalade.
- **Relevé nouveau, à ficher à part.** `distribution.rs:302-312` ne filtre pas par identité : la révocation d'un autre poste donne
  `ClientIdentityMismatch` (`certificates.rs:473`) et bloquerait ses mises à jour de confiance jusqu'à l'expiration de la feuille révoquée. Par
  lecture, à reproduire.
- **D-111.** Fidèle sur le cœur, incomplète. Ajouter : un tunnel établi perdu reste protégé ; mort du moteur ou de l'interface, accès rétabli (ADR
  règle 4, SRS-ORI-023) ; SDD-MEC-19 (nom résolu avant le montage, adresse réutilisée, ancien tunnel gardé au changement de profil, essais Windows
  avant de coder) ; réécrire `adapter_stays_mounted_after_failure` et `failed_handshake_keeps_the_adapter_until_explicit_disconnect` ; TESTING
  invariant 5, README d'Orion, ARCHITECTURE. Plateformes : essais exigés sous Windows, mais le contrôleur est commun et la règle n'est pas limitée.
  Linux n'a pas de profil protégé (SDD-LIM-02), pas pour autant exempt (profil classique ; échéance à définir sans handshake). Disparition de
  l'interface à la mort du processus : à vérifier sous Linux et macOS. Recaler VIE-09 (PROP-VIE, TLA-09, EXP-03, EXP-09).
- **D-112.** Fidèle. Ajouter : le blocage cesse au retrait ou au commit d'un nouveau PSK ; il tient même si chaque retrait est refusé, sur un flux
  continu (SRS-PSK-058) ; 25 h ou 120 Gio ; essai correspondant. Il n'est pas conçu (SDD-MEC-12, piste nftables, hors `heliosd`) : concevoir avant de
  corriger, gateway Linux seulement. Ne pas affaiblir le retrait à 24 h ; V5 §12.3 à compléter ; recaler les lots de retrait et de vivacité (PROP-VIE,
  PROP-ETAT).
- **Hors fiches.** VIE-01 (exception MTU, FORMAL-MAPPING §8 point 3) : décision à porter au catalogue. ETAT-04 : D-113 touche la persistance du
  plancher (PROP-ETAT, TLA-04, TLA-06, EXP-06) ; l'ordre durable avant signature ne doit pas bouger.

## Non vérifié

Aucun essai ni course reproduite, dont les deux effets de D-115 et le relevé nouveau ; formats de clé acceptés par la crate `defguard` (repris de
D-108) ; effet d'un saut d'horloge réel ; D-110 face au renouvellement dans le tunnel, lu en partie ; mémoire des rejeux côté gateway ; comportement
Linux et macOS à la mort du processus ; affichage de l'interface et du mode sans écran.
