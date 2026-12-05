# F14-a : installer une rotation de CA en retard

Statut : **implémenté** (branche `feat/f14a-installation-tardive`), 24 novembre
2026. Approche A choisie par l'opérateur le 24 novembre 2026. Lot sans nouvel
objet signé ni nouvelle cérémonie.

## 1. Besoin

Une rotation `CA-PQ` ou CA TLS acceptée par Astra mais pas encore posée sur la
gateway à `activation_at` (7 jours par défaut) est aujourd'hui sans issue : la
gateway la refuse, Orion affiche « Délai dépassé » et « Intervention manuelle
requise ». Astra avance seul à `not_after`, la gateway reste sur l'ancienne
ancre.

**But** : tant que `not_after` n'est pas atteint, la reprise pose la transition
déjà signée, sans clé ni geste nouveau.

## 2. Hors périmètre

- **Après `not_after`** (37 jours par défaut) : « Intervention manuelle requise »
  reste. Promouvoir sans recouvrement (approche B) n'est pas étudié ici.
- **Les postes** qui ont manqué la transition : règle inchangée (§8.1.1 de
  ROTATION-CERTIFICATS ; réparation par l'opérateur).
- **L'identité de la gateway** (`install_transition`) : refus inchangé.
- Toute nouvelle signature.

## 3. Constat dans le code

- Le refus est une comparaison d'horloge dans `aether` :
  `GatewayIdentityState::apply_ca_transition`
  (`state/gateway_identity.rs:546`) et `ClientTlsCaState::apply_transition`
  (`state/client_identity.rs:50`). La signature se vérifie sans l'horloge.
- Ces deux fonctions servent aussi aux **postes** (`orion-core/src/certificates.rs`),
  dont la règle ne doit pas bouger.
- Pour une transaction destinée à un poste, §8.1.1 interdit l'installation
  tardive. Aucune règle équivalente n'a été trouvée pour la gateway ; §4.1
  interdit d'installer avant `not_before` et ne dit rien du recouvrement.
- Une fois posée, une transition se comporte selon l'horloge seule
  (`acceptable_anchors`, `promote_ca_if_due`, `promote_if_due`) : posée en
  retard, elle mène au même état qu'à l'heure.
- Le journal d'Orion garde la transition jusqu'à la confirmation de la gateway.
- « Le coffre ne peut plus en signer une autre » n'est plus exact pour la
  `CA-PQ` depuis le lot 5c, mais la clé gardée est réservée aux révocations et
  ne sert pas ici.

## 4. Approches

- **A, retenue : installation tardive sur la gateway**, jusqu'à `not_after`.
- **B : A, plus une installation après `not_after`** avec promotion immédiate.
  Écartée : pas de recouvrement, effet sur les feuilles encore sous l'ancienne
  CA non étudié.
- **C : re-signer une transition.** Écartée : même époque avec d'autres octets,
  donc conflit chez Astra et sur les postes (§4.2) ; inutilisable pour une
  rotation antérieure au lot 5c.

## 5. Conception

### 5.1 `aether`

Les deux fonctions reçoivent la limite d'installation, que chaque appelant doit
nommer :

```rust
pub enum InstallLimit {
    /// Refused from `activation_at`: the rule of a client (§8.1.1).
    Activation,
    /// Refused from `not_after`: the gateway installs its own anchors late.
    Retirement,
}
```

- Le poste (`orion-core`) passe `Activation` : comportement et message inchangés.
- Le registre de la gateway (`helios-provisioning`) passe `Retirement`. Le refus
  devient « … retires in the past » à partir de `not_after` inclus.
- L'ordre des contrôles ne change pas : révocation, rejeu (`AlreadyPresent`),
  rotation déjà en cours, vérification complète, puis limite.

### 5.2 Gateway

Les routes `POST /api/certificates/ca-transition` et
`client-tls-ca-transition`, et les commandes hors ligne
`heliosd install-ca-transition` et `install-client-tls-ca`, passent par le
registre et profitent toutes du changement, sans nouvelle route ni option.

- Le journal (`warn`) dit qu'une installation est tardive et jusqu'à quand les
  deux ancres sont acceptées.
- **CA TLS** : l'ensemble des racines QUIC est lu au démarrage. Une installation
  tardive demande donc un redémarrage de `heliosd`, comme une installation à
  l'heure en demande un pendant le recouvrement. Aucun redémarrage automatique.

### 5.3 Orion

`next_step`, journal `Applied`, gateway lue, ancre suivante absente :

| Horloge du poste | Aujourd'hui | Après |
| --- | --- | --- |
| avant `activation_at` | `Install` | `Install` |
| `activation_at` ≤ t < `not_after` | `InstallDeadlinePassed` | `Install` |
| t ≥ `not_after` | `InstallDeadlinePassed` | `InstallDeadlinePassed` |

La reprise automatique à la montée du tunnel suffit : ni bouton, ni clé. Si la
gateway tient déjà l'ancre, rien ne change (`SendVaultCopy`).

Textes, mêmes composants :

| Situation | Texte |
| --- | --- |
| avant `activation_at` | « à installer avant le … » (inchangé) |
| entre les deux | « Installation en retard : possible jusqu'au `not_after` » (avertissement) |
| après `not_after`, sans réponse de la gateway | « Délai d'installation passé : à vérifier à la connexion » (inchangé) |
| `InstallDeadlinePassed` | « Délai dépassé le `not_after`. Intervention manuelle requise. » (bloquant) |

### 5.4 Versions mêlées

Orion à jour devant une gateway plus ancienne : elle répond `409`, Orion affiche
le refus de la gateway comme tout refus d'installation (`GatewayRefused`), garde
le journal, et la reprise suivante réessaie. Mettre la gateway à jour débloque.
Orion ancien devant une gateway à jour : affichage actuel, rien n'est perdu.

## 6. Sécurité

- Rien n'est accepté sans la vérification complète : époque exacte +1, ancre
  sortante, deux signatures (`CA-PQ`) ou signature `CA-PQ` (CA TLS), non révoquée.
- Le recouvrement n'est pas prolongé : `not_after` reste celui de l'objet signé.
- Un objet gardé puis présenté en retard n'ouvre rien de plus que la même
  présentation à l'heure. Passé `not_after`, il est refusé.
- Une transition dont le journal a été écarté (signée, jamais acceptée par
  Astra, coffre suivant abandonné) reste installable par qui en détient les
  octets et administre la gateway. Cette fenêtre allait jusqu'à `activation_at`
  et va désormais jusqu'à `not_after`. Installée, elle fixe une ancre que
  personne ne détient et bloque la rotation suivante (déjà en cours). Elle
  exige l'administration de la gateway : impact faible.
- `CA-PQ` compromise : §9.3 inchangé, une rotation ordinaire n'est pas la réponse.

Limite : le recouvrement restant est plus court. Une installation la veille de
`not_after` laisse un jour pour « Tout renouveler » (délégation, identité).

## 7. Tests

- `aether`, pour chaque CA : `Retirement` accepte à `activation_at` et à
  `not_after - 1`, refuse à `not_after` ; `Activation` refuse à `activation_at` ;
  après une installation tardive l'ancre suivante est acceptée aussitôt, puis
  promue à `not_after` ; signature fausse, époque fausse, ancre révoquée et
  rotation en cours restent refusées en retard ; rejeu tardif `AlreadyPresent`.
- `helios-provisioning` : persistance d'une installation tardive, relue après
  réouverture ; refus sans écriture à `not_after`.
- `orion-core` : un poste refuse toujours à partir de `activation_at`.
- `astra-operator` : les trois lignes de 5.3, aux bornes exactes, pour les deux
  CA et sans campagne ; `409` d'une ancienne gateway, journal conservé.
- IHM : les quatre textes de 5.3.
- Recette `MANUAL-TESTING` « R. F14-a » (cible, plus tard) : laisser passer
  `activation_at` hors tunnel, reconnecter, constater l'installation.

## 8. Documentation

- ROTATION-CERTIFICATS : §9.2 (CA-PQ) et §9.4 (CA TLS) disent la règle de la
  gateway ; la règle des postes (§8.1.1) est citée comme inchangée.
- RENOUVELLEMENT-CERTIFICATS « Limites connues », ROADMAP F14-a, spec 5b §5.4
  (renvoi), commentaires de code périmés (`rotation_journal.rs`,
  `MIN_PREPARE_DAYS`, `JournalView`).

## 9. Laissé au réalisateur

Nom exact du type et place des tests ; formulation anglaise des journaux.
`feat` sans rupture pour l'utilisateur : mineure de Helios et d'Orion par
`version.py`.
