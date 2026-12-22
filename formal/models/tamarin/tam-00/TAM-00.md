---
task: TAM-00
batch: B19
repo_sha: 0d2e415b6fb5f308b51afaafb8618e73e85a9305
inputs:
  - {path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md, git_blob_or_sha256: 279a9610cd190e96f10adb139bcc205de202164f}
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 3882b7d09825fc6bfe8f60e93980711e5a753506}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/models/composition/cmp-01/NOTIONS.md, git_blob_or_sha256: b49d9cc6396d01cb10e97ae846bfe9e3228f026e}
  - {path: formal/governance/CORRECTIONS.md, git_blob_or_sha256: da4add76381e04372d5f948eee1ec88853f4ac21}
  - {path: formal/specification/reference/spec-adversary/adversary.yaml, git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}
  - {path: formal/specification/reference/spec-gate/spec-gate.yaml, git_blob_or_sha256: 65a6a932c5647198e0881002705f7a655187e000}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/reference/spec-interfaces/interfaces.yaml, git_blob_or_sha256: 9e38b2cacac666fbf82622618dcb1abe8be0eade}
  - {path: formal/specification/reference/spec-semantics/semantics.yaml, git_blob_or_sha256: df152b4ea59ced5693817a3527105e7f0e5a314a}
  - {path: formal/specification/reference/spec-state/state.yaml, git_blob_or_sha256: c44c4718ead899e3e7e22f7e77c50fbe8e9d8651}
  - {path: crates/aether/src/key_negotiation/authentication.rs, git_blob_or_sha256: 4d586e91c19b0f4a84c7333a87c1455d67dbcc47}
  - {path: crates/aether/src/key_negotiation/messages.rs, git_blob_or_sha256: b7cff93e56a0aedba1f8b835886214fe69dc498c}
  - {path: crates/aether/src/key_negotiation/mod.rs, git_blob_or_sha256: 07a1b6d212a01ff2cb5b2814429704122a61e4ac}
  - {path: crates/aether/src/key_negotiation/derivation.rs, git_blob_or_sha256: a566ddc95df248e3a2a2f69c75cb0f60fa5421e2}
  - {path: formal/models/tamarin/tam-00/challenge.spthy, git_blob_or_sha256: 8a8512c8e25bb6c7275d4a978c807127ded08725}
  - {path: formal/models/tamarin/tam-00/channel.inc, git_blob_or_sha256: 13346aa7cbe576bbf360bda61a816e4f96235b62}
  - {path: formal/models/tamarin/tam-00/channel.spthy, git_blob_or_sha256: 518107a6d4c77b9b46b590c5ae9f5cb24a4242fd}
  - {path: formal/models/tamarin/tam-00/check_challenge.py, git_blob_or_sha256: 5baa0458a5513fae9c95aa0582c1d2597f2cd249}
  - {path: formal/models/tamarin/tam-00/check_core.py, git_blob_or_sha256: 9da7f67e32f1fe8f7ba7b5347b6864f4ef340120}
  - {path: formal/models/tamarin/tam-00/exchange.spthy, git_blob_or_sha256: a0f5a2ed3d0d2ef509a0236eeee4a6ca2013f01b}
  - {path: formal/models/tamarin/tam-00/possession.inc, git_blob_or_sha256: 4d49c910edb3e0335e7b4f78218abf73306528f0}
  - {path: formal/models/tamarin/tam-00/possession.spthy, git_blob_or_sha256: accaf0b947a78bb71b638b8fdeb871b00034ddcf}
  - {path: formal/models/tamarin/tam-00/primitives.inc, git_blob_or_sha256: 0fa819431931d12b0a56fb2e3aff184bb84fc4a4}
  - {path: formal/models/tamarin/tam-00/primitives.spthy, git_blob_or_sha256: c187050836dce767d72376ac247995295d097c65}
  - {path: formal/models/tamarin/tam-00/replay.py, git_blob_or_sha256: 0047284956573db8deba89ad62d6fab6a6718bcb}
tool:
  name: tamarin-prover
  version: "1.12.0"
command: python3 -B formal/models/tamarin/tam-00/check_core.py
bounds: 90 s par théorie et variante, +RTS -N2 -M2G -RTS, sans borne de sessions ni graine imposée
verdict: ouverte
limits: Banc de composants uniquement. Les obligations v5 attendent les modèles applicatifs et la correspondance Rust.
reviewer: Codex review_b19
artifacts:
  - {path: /tmp/helios-tam-00-1_c_5qpm/channel-BASE.log, sha256: 5ec37461ea44a39c440761fe1f3eec05eead4096479516220c2df348c1a2e919}
  - {path: /tmp/helios-tam-00-1_c_5qpm/channel-CLIENT.log, sha256: 9be65102bd2df294e010ae1ea10b4dd87e1dd7a7c2f1e6a5d8642a717986fc9a}
  - {path: /tmp/helios-tam-00-1_c_5qpm/channel-INJECT.log, sha256: ed29b7053207841ca857f326a56f60755792293633b6132627532868b9e44e87}
  - {path: /tmp/helios-tam-00-1_c_5qpm/channel-SERVER.log, sha256: 3bcd5634fea70aa8fe0c8a698590c300cf261a018a4a65027f3c28d1b787eaad}
  - {path: /tmp/helios-tam-00-1_c_5qpm/exchange-BASE.log, sha256: c266693f781c29cf344a7f8561365df7f71f5ed4239a928e7f0f5db5e1edc53d}
  - {path: /tmp/helios-tam-00-1_c_5qpm/possession-BASE.log, sha256: 14d1228768ebf9ef5fc719a16d6f2482e9a524b11d1be423cce9600867d0138b}
  - {path: /tmp/helios-tam-00-1_c_5qpm/primitives-BASE.log, sha256: 66ff8083c89dcd525a879cced1787a33e4929e1130d0c20734cc0824e2890daf}
  - {path: /tmp/helios-tam-00-1_c_5qpm/primitives-DISCLOSE.log, sha256: 19323bbf76f0cd2ca1ec63674a9b2f0c70bd605e75c1f0a41b667368423bd422}
---

# TAM-00 — Noyau Tamarin

Codex maintient les trois inclusions de ce répertoire. Révision du banc
`0d2e415b`, sources Rust et contrat lus à `0c5d6c77`. Aucun résultat de
propriété à importer dans IND-01. Le registre n’attribue aucune obligation à
TAM-00. Les lemmes servent à vérifier les abstractions avant composition.

## Contrat d’utilisation

- Inclure `primitives.inc` avant les règles, éventuellement `possession.inc`
  puis `channel.inc`. Les fichiers `.spthy` sont des bancs autonomes.
  Ne pas importer leurs règles d’initialisation ou leurs mutations dans les
  théories applicatives. Les noms d’actions des bancs sont locaux, sauf les
  deux événements `ChannelAuthenticatedAt*` de SPEC-EVENTS.
- Canal (§3.3, §4.1, C-03.3-01 à 05, C-04.1-15). Le scénario fournit
  `AcceptedTls(f,g,a)` après validation des feuilles cliente et serveur,
  avec l’ancrage effectif du profil. La sonde prend la feuille serveur comme
  épingle (D-55). Les deux authentifications partagent un instant dans la
  projection réussie. Séparer ces instants avant d’étudier une rotation
  pendant TLS. Le canal ne donne ni résolution, ni admission, ni paire
  TLS/PQ (D-42, D-44, D-49, IFC-01.c7, MEN-06 à 08).
- L’émetteur honnête exige `!Endpoint(c,u,f)`, consomme
  `Idle(c,u,v)` et produit `Frame(c,u,v,m)`. Le récepteur exige son propre
  `!Endpoint(c,v,g)`, consomme la trame et restitue le jeton pour poursuivre.
  Une trame au plus par sens, aucun nouvel envoi dans ce sens après perte.
  L’autre sens reste indépendant. Le scénario doit gérer la fermeture et
  l’état des rôles. Pas de garantie de livraison, d’équité ou de délai.
- `ADV-NET` est projeté sur l’ordonnancement, le retard et la perte d’une
  trame applicative (IFC-01.c6/c8). Les identifiants de connexion sont
  publics. Intégrité, confidentialité du contenu et isolation des connexions
  honnêtes sont **supposées** (HYP-01, IFC-01.c1/c2, sans reprise). Aucun
  modèle de Retry, de paquets, de ressources ou de métadonnées. HYP-07
  définit le scénario. Avec `CLIENT` ou `SERVER`, fournir respectivement
  `ClientAccess(f,g)` ou `ServerAccess(f,g,a)` pour ouvrir une autre
  connexion avec une extrémité contrôlée (projection d’accès ADV-C-TLS ou
  ADV-G-TLS). Elle lit et choisit ses trames. Aucune capacité ML-DSA
  implicite, aucune lecture rétroactive. Les dates, divulgations et autres
  capacités des profils complets restent à instancier par les lots aval.

## Termes et hypothèses résiduelles

IFC-03.c1 à c5 sont des idéalisations. Aucune hypothèse cryptographique
n’est déchargée. Les valeurs `Fr` sont distinctes dans toute une exécution
(HYP-04, réservée ici aux tirages honnêtes et identifiants du banc).

- §8 et §9.1. Signature parfaite `signing` (HYP-02), hachage libre
  `h` (HYP-12), HMAC-SHA-256 libre `mac256` (HYP-13, HYP-19). Le nom
  d’IFC-03 mentionne HMAC-SHA-512. Pour l’engagement et la possession,
  le contrat §4.2, §9.1 et §15 prescrit SHA-256. La sonde signe un seul
  message par clé. Elle ne modélise ni contexte ML-DSA ni autorisation.
  Le PSK statique reste la clé configurée, sans dérivation.
- §9.2, C-09.2-01 à 10. `kem_ct(kem_pk(k),s,r)` est une enveloppe
  symbolique de secret `s` avec aléa `r`. La décapsulation sous `k`
  restitue le sous-terme `s` (HYP-03). Le constructeur public permet de
  choisir un secret connu. L’encapsulation honnête tire les deux valeurs
  indépendamment. Une entrée arbitraire peut laisser `DecapTerm` irréduit.
  Aucune conclusion sur les rejets FIPS 203, les clés malformées ou la
  liaison clé/chiffré du corpus S30 (NOTIONS N2). Cette abstraction locale
  n’importe pas la bibliothèque S30. L’effacement de la clé dans la trace
  composée est la consommation du fait linéaire avant dérivation (D-50).
- §10.1 et §10.2. `negotiated(S,C,T,NO,NH,timestamp,SN,KO,KH)`
  sépare extraction et expansion par constructeurs libres (HYP-14).
  L’injectivité symbolique explique le contrôle sur KH. Le banc composé
  utilise la connexion comme transaction et des constantes publiques pour
  les autres champs. Aucun argument computationnel ou quantique.
- §15. Le module facultatif utilise le groupe Diffie-Hellman de Tamarin
  pour l’égalité des deux calculs honnêtes (MEN-02, IFC-09.c3). HYP-20
  reste ouverte. Aucune validation X25519, preuve de possession, signature
  d’invitation ou liaison à une demande réelle n’en découle.
- Les tuples gardent les champs, sans représentation binaire. D-60 empêche
  d’en déduire une conformité octet par octet. Voir le
  [point de reprise](../../../governance/checkpoints/B19.md).

## Reproduction et observations

Maude 3.5.1, Tamarin 1.12.0, Python 3.14.4. Depuis la racine, la commande
de l’en-tête lance chaque variante avec `--quit-on-warning --prove`
et conserve la sortie complète dans un nouveau répertoire temporaire.
Les journaux locaux de l’en-tête peuvent expirer. Le script contrôle les
noms et les verdicts, y compris les contre-exemples. Une interruption
laisse le résultat ouvert. Le plafond RTS borne le tas, pas le RSS.

| Théorie | Variante | Vérifiés | Contre-exemple attendu |
| --- | --- | ---: | --- |
| primitives | base | 8 | aucun |
| primitives | DISCLOSE | 7 | honest_secret_private |
| channel | base | 4 | aucun |
| channel | CLIENT | 5 | aucun |
| channel | SERVER | 5 | aucun |
| channel | INJECT | 3 | origin |
| exchange | base | 2 | aucun |
| possession | base | 2 | aucun |

Traces déterminantes, dans l’ordre des actions utiles.

- `Offered → Replied → UsedKey → Derived` atteint une dérivation commune.
  `fixture_agreement` ne couvre que cet aller-retour honnête. Les deux
  calculs de possession atteignent aussi un même tag.
- `DISCLOSE` donne `HonestKey → Encapsulated → Disclosure → K(s)`.
  La divulgation du secret de session contredit la confidentialité de la
  sonde dans le modèle muté. Elle ne représente pas tout ADV-KEM-SS.
- `INJECT` donne `MutualTls → Inject → ReceiveProbe` sans envoi du rôle
  source. L’origine est contredite dans le modèle muté. Les contrôles
  d’accès séparés atteignent en outre une entrée choisie puis une lecture
  de la réponse sur la même connexion.
- Rejouer séparément `python3 -B formal/models/tamarin/tam-00/check_challenge.py`.
  La projection antérieure (D-10) reste indépendante du canal commun.
  B20 doit raccorder les événements applicatifs et les décisions de
  confiance, puis faire vérifier la non-vacuité avant le pilote B21.
