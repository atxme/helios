# Mises à jour reçues de `main`, 25 décembre 2026

Pour Fable. Ce fichier résume ce que le responsable a changé dans `main` hors de la
campagne, de Helios 6.9.7 à 6.10.1 (`c95cd7f2`, déjà fusionnée ici par `6e2585cf`).
Il ne modifie ni les fiches, ni les modèles, ni les propriétés : les effets formels
indiqués sont à vérifier par la campagne.

## 1. Vue d'ensemble

| Fiche | Écart | Changement | Version | Commit | Clause |
| --- | --- | --- | --- | --- | --- |
| question 6 | ECA-53 | pair `ml_kem` sans PSK : clé aléatoire, plus de clé nulle | 6.9.7 | `d2c80941` | V5 §11.1, §12.2, §12.5 |
| question 4 | ECA-54 | registre de certificats disparu : refus de démarrer | 6.10.0 | `2bb01dac` | ROTATION §10.2 |
| — | ECA-09 | clé de l'émetteur délégué d'Astra chiffrée | 6.10.0 | `4456877f` | ADR-008 §3 |
| — | ECA-10 | `POST /api/firewall/rules`, sans effet, supprimée | 6.10.0 | `d5286a9a` | aucune |
| D-123 | ECA-38 | révocation répétée par Astra : succès sans effet | 6.10.0 | `5b618f6f` | ROTATION §4.2 |
| D-130 | ECA-49 | révocation manquée : le poste applique la suivante | 6.10.1 | `7e8b2105` | ROTATION §4.2 |
| D-138 | ECA-49 | révocation ancienne, feuilles déjà révoquées : sans effet | 6.10.1 | `7e8b2105` | ROTATION §4.2 |
| D-126 | ECA-47 | version exigée par `POST /api/network` | 6.10.1 | `b5a23019`, `0a09ed5c` | V5 §11.2 |
| D-143 | ECA-50 | rotation de la clé de service d'Astra reportée | 6.10.1 | `7e8b2105` (texte) | ROTATION §12.1, §12.5 |

À corriger dans `fixes.yaml` : D-126, D-130 et D-138 viennent de la branche
`fix/missed-revocation`, non de `fix/security-lot-2026-12-25`. Seule D-123 vient de
cette dernière, et elle est livrée dès Helios 6.10.0.

## 2. Détail

### ECA-53 — pair `ml_kem` sans PSK

- **Avant :** le pair était posé sans PSK, donc sous la clé nulle : la seule clé privée
  WireGuard suffisait pour ouvrir un tunnel.
- **Maintenant :** `heliosd` pose une clé aléatoire que personne ne détient
  (`crates/heliosd/src/static_psk.rs`, `blocking_key`). Le slot reste vide : cette clé
  n'est pas un PSK.
- **À vérifier :** un modèle où « slot vide » vaut « clé nulle » dans le backend est à
  reprendre. Les pairs `static_psk` sans PSK et les pairs WireGuard simples restent
  joignables avec leur seule clé.

### ECA-54 — registre de certificats disparu

- **Avant :** un registre supprimé passait pour « jamais créé ». Ses révocations étaient
  oubliées et les empreintes de `network.toml` reprenaient la main.
- **Maintenant :** un témoin, `certificates.json.witness`, est posé à côté du registre.
  Témoin présent et registre absent : `heliosd`, `peer add` et `init-trust-domain`
  refusent.
- **Limites :** ne sont vus ni la suppression des deux fichiers, ni le retour d'une
  ancienne copie, ni une perte entre la création du registre et le démarrage suivant.
- **À vérifier :** l'état « registre absent » n'est plus atteignable depuis « registre
  utilisé » par la seule perte du registre.

### ECA-09 — émetteur délégué d'Astra

- **Avant :** la clé d'émission déléguée était en clair dans le volume d'Astra.
- **Maintenant :** elle est chiffrée sous une clé que `heliosd` dérive de son secret TPM
  à chaque démarrage et remet à Astra par un répertoire en mémoire
  (`crates/heliosd/src/astra_seal.rs`, `crates/astra/src/issuer/seal.rs`). Astra n'accède
  pas au TPM.
- **Limites :** `root` sur la gateway en marche lit la clé. La clé de service et la clé
  du canal privé d'Astra restent en clair, en `0600`.
- **À vérifier :** pour les profils qui divulguent cette clé, une copie du volume ne
  suffit plus. Une compromission de l'hôte en marche suffit toujours. Les sauvegardes
  antérieures la contiennent encore en clair, jusqu'à une nouvelle délégation.

### D-123 — révocation répétée côté gateway

- **Avant :** la répétition à l'identique était refusée ; après une réponse perdue,
  l'approbation d'Astra restait en attente.
- **Maintenant :** `heliosd` garde **en mémoire** l'empreinte de la dernière révocation
  appliquée et répond par un succès sans écrire
  (`crates/heliosd/src/certificates/astra.rs`).
- **Limites :** après un redémarrage, ou si une autre révocation a suivi, la répétition
  est refusée, sans changer l'état.

### D-130 et D-138 — époques de révocation côté poste

- **D-130 :** Orion accepte une révocation d'époque supérieure à `current + 1` si l'ancre
  épinglée la signe. Son compteur prend l'époque reçue. Il n'apprend pas les empreintes
  manquées.
- **D-138 :** Orion ignore une révocation d'époque inférieure, signée par l'ancre
  épinglée, dont **toutes** les feuilles sont déjà révoquées dans son registre.
- **Inchangé :** Astra et la gateway refusent toujours un saut. L'émission reste à
  `revocation_epoch + 1`. Une autre révocation au même compteur est un conflit ; une
  ancienne qui nomme une feuille non révoquée est un rollback.
- **Code :** `verify_after_missed` et `verify_without_counter`
  (`crates/aether/src/certificates/revocation.rs`), `has_withdrawn_every_leaf_of`
  (`state/ledger.rs`), application dans `crates/orion-core/src/certificates.rs`.
- **Limite :** une fois les feuilles expirées et purgées, l'ancienne révocation n'est plus
  reconnue. Astra cesse de la servir à la même échéance : reste l'écart d'horloge.
- **À vérifier :** `TrustRevocationDecided` (`spec-events/events.yaml`) et AUD-07 §2
  décrivent l'émission et restent justes. En réception, le compteur du poste est
  strictement croissant, mais **plus séquentiel** : un invariant « `+ 1` à chaque pas »
  y serait faux.

### D-126 — version de la configuration réseau

- **Avant :** un corps de `POST /api/network` préparé avant un retrait réadmettait le pair.
- **Maintenant :** `GET` rend une version dans `ETag`, `POST` l'exige dans `If-Match` :
  `428` si elle manque, `409` si la configuration a changé. Rien n'est écrit dans les deux
  cas. La version couvre toute la configuration sans ses secrets, interfaces montantes et
  planchers compris (`declared_fingerprint`, `crates/aether/src/config.rs`).
- **À vérifier :** la limite « un fichier préparé avant un retrait réadmet le pair » est
  retirée du §11.2. `POST /api/peers` et `POST /api/peers/revoke` n'exigent pas de version.

### D-143 — clé de service d'Astra

Texte seul : la rotation est reportée (ROTATION §12.5). Une clé compromise impose un
réenrôlement. `astra_service_key_epoch` reste réservé et ne change donc pas en pratique.

## 3. Ce qui revient à la campagne

| Sujet | Décision du responsable |
| --- | --- |
| D-164 (question 26) | **oui** : Orion écrit la validation signée avant de l'envoyer, dans un fichier à part, à côté de son coffre (`%ProgramData%\helios\orion\<SID>` sous Windows, non `%APPDATA%`), sans rien afficher. Il renvoie ces octets à l'identique, puis efface le fichier à la réponse ou à l'échéance |
| D-131 | comparer aussi les interfaces montantes sous le verrou, et corriger la phrase du §11.2 qui les exclut. La version de D-126 ne couvre que les changements antérieurs à la lecture faite par la requête |
| D-136, D-139 (questions 21, 22) | l'époque de l'abandon est consommée, et le poste accepte l'abandon signé |
| D-125, D-127 | inchangé : à la campagne |

## 4. Vérifié et non vérifié

- **Helios 6.10.0 :** 5793 tests Rust réussis, 2 ignorés. **Helios 6.10.1 :** 5795, 2
  ignorés. Dans les deux cas, 862 tests avec les options par défaut de `heliosd`, banc
  réseau (29 vérifications) et campagne simulée (31) sans échec. Douze protections retirées
  une à une : un test échoue à chaque fois. Détail :
  [VTR](../../docs/engineering/VTR.md), lignes VTR-28 à VTR-30.
- **Test instable réparé :**
  `a_refused_certificate_body_is_journalled_without_its_values` échouait parfois ; le
  défaut était dans le test (`e01c6e93`). Les cibles de `fuzz/` compilent de nouveau.
- **Non fait :** régression sur la branche de la campagne après la fusion, essai sur la
  gateway réelle, relecture par un relecteur distinct.

## 5. Où trouver le reste

- Exigences ajoutées ou changées : SRS-PSK-068, SRS-SEC-012, SRS-ADM-043, SRS-PKI-061 et
  SRS-PKI-063 à SRS-PKI-065 ([SRS](../../docs/engineering/SRS.md)).
- Écarts soldés : [ECARTS](../../docs/engineering/ECARTS.md) §4.
- Correspondance avec les fiches et réponses du responsable :
  [FORMAL-MAPPING](../../docs/engineering/FORMAL-MAPPING.md) §8.
