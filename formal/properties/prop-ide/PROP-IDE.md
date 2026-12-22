---
task: PROP-IDE
batch: B15
repo_sha: f9555c87b8919d4e8501dc6d81796dda72ae5380
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: a73f01eb491ff58d6fb36f3b7211c1059c224515}
  - {path: docs/specification/ROTATION-CERTIFICATS.md, git_blob_or_sha256: 9a74d34bab2c61f797b82ac2189ea3d9746d9f6e}
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}
  - {path: formal/specification/MODEL-SEMANTICS.md, git_blob_or_sha256: 48687c4d602eba04f0573ab38ab853d1ce89b1a0}
  - {path: formal/specification/reference/spec-events/events.yaml, git_blob_or_sha256: 3b7eb7e511ddadfad12f4ee34cd03c42a24ebca2}
  - {path: formal/specification/reference/spec-hypotheses/hypotheses.yaml, git_blob_or_sha256: 786b6c60a98d4cefe8688d263a1853783a333955}
  - {path: formal/specification/audit/aud-gate/gate.yaml, git_blob_or_sha256: 32e560172e0a6ab23ff7d4ecad28721b74fd112d}
  - {path: formal/specification/audit/aud-05/ambiguities.yaml, git_blob_or_sha256: e13269000774f3537ba8c8baaba67d973a25991d}
  - {path: formal/properties/prop-schema/schema.yaml, git_blob_or_sha256: 79e8031e9fbb38b41fa738730a757b6f1c32cbe4}
  - {path: formal/properties/prop-schema/mutation-lot.yaml, git_blob_or_sha256: 9d2c0f05d27aa80b170c9ce5f8339b318983128e}
  - {path: formal/TASK-REGISTRY.yaml, git_blob_or_sha256: 8ea742f24081963318f667a6fa828315ee53bdee}
  - {path: formal/governance/CORRECTIONS.md, git_blob_or_sha256: da4add76381e04372d5f948eee1ec88853f4ac21}
  - {path: formal/specification/reference/spec-adversary/adversary.yaml, git_blob_or_sha256: 4055e130b0d369cda668ba2c9e8fd8c81f512a27}
  - {path: formal/properties/prop-fra/prop-fra.yaml, git_blob_or_sha256: bc833669c6e19e4131269345aca8b6e839507886}
  - {path: formal/properties/prop-fra/check_props.py, git_blob_or_sha256: fc1a1c1c8a77a68460aef063869f6c852ab850f3}
tool:
  name: python3 + PyYAML
  version: "3.14.4 / 6.0.3"
command: python3 -B -I formal/properties/prop-ide/check_ide.py
bounds: n/a (énoncés de propriétés ; aucun outil de preuve, aucun build, aucun test Rust)
verdict: ouverte
limits: >-
  Aucun modèle exécuté. Les validateurs ne contrôlent ni la logique des énoncés ni l'effet réel des mutations.
  Contrat lu par sections (§3, §4, §5.3, §7, §8, §10.2, §11, §13, §17, §19 et la rotation) et non en entier.
  Rust lu seulement aux ancres citées.
reviewer: à désigner
artifacts: []
---

# PROP-IDE : identité, format et authentification (B15)

Décomposition de `IDE-01` à `IDE-04`, `FIL-01` à `FIL-03` et `AUT-01` à `AUT-03`. Le registre qui fait foi est
[`prop-ide.yaml`](prop-ide.yaml) ; les blocs ci-dessous en sont engendrés par `check_ide.py --write`, qui les compare à chaque
contrôle. Ce lot énonce : il n'établit rien. Les tâches Tamarin, TLA+, automates temporisés et Rust prouveront exactement ces énoncés.

Lecture des énoncés : `Evenement(args)@i` est un événement d'`events.yaml` à l'instant `i` ; les arguments après `;` sont ajoutés au
fait de modèle (révision R-01) ; `_` est un argument anonyme ; `g` gateway, `p` pair, `s` connexion de la gateway, `s0` connexion d'Orion,
`c` challenge de la connexion, `c0` challenge reçu par Orion, `t` transaction, `m` mode, `req` et `resp` termes signés, `tgt` gateway désignée,
`τ` temps monotone de la gateway, `τo` celui d'Orion. Les noms en minuscules suivis de `(` sont des fonctions de modèle ; les noms de
`model_names` sont des constantes ; tout autre nom est lié par un quantificateur (règle Y-05). `honnete(p)` restreint un énoncé à un client
dont les événements d'Orion existent (révision R-03). Les profils de chaque fiche sont ceux du noyau de 19 profils ; les profils du
registre hors noyau n'apparaissent que dans la table des compromissions.

Un énoncé est une implication ou une atteignabilité ; chaque obligation est couverte clause par clause ; chaque nature du catalogue est portée.

<!-- BEGIN:conventions -->

<!-- END:conventions -->

## Couverture

<!-- BEGIN:couverture -->
| Obligation | Clause | Texte du catalogue | Propriétés | Note |
| --- | --- | --- | --- | --- |
| IDE-01 | C01 | Une session QUIC v5 utilise l'ALPN v5, TLS 1.3 mutuel | IDE-01-P01, IDE-01-P02, IDE-01-P12 |  |
| IDE-01 | C02 | et une authentification courante | IDE-01-P05, IDE-01-P06, IDE-01-P13 |  |
| IDE-01 | C03 | Ni reprise ni 0-RTT ne réintroduisent une identité ancienne | IDE-01-P03, IDE-01-P04, IDE-01-P06 |  |
| IDE-01 | C04 | Orion vérifie le nom | IDE-01-P07 |  |
| IDE-01 | C05 | et l'épinglage de la gateway | IDE-01-P08, IDE-01-P09, IDE-01-P10, IDE-01-P11 | P11 : une seule couche de la gateway compromise ; P10 : D-55-contrat. |
| IDE-02 | C01 | L'identité TLS admise détermine un unique pair avant le challenge | IDE-02-P01, IDE-02-P07 |  |
| IDE-02 | C02 | La clé WireGuard déclarée doit correspondre à ce pair | IDE-02-P08, IDE-02-P09 |  |
| IDE-02 | C03 | L'unicité des empreintes tient également au chargement | IDE-02-P02, IDE-02-P03, IDE-02-P05 | P02 et P03 : à l'admission ; P05 : au démarrage. |
| IDE-02 | C04 | et au rechargement | IDE-02-P04, IDE-02-P06 |  |
| IDE-03 | C01 | Côté gateway, TLS et PQ appartiennent à la même génération cliente admise | IDE-03-P01 |  |
| IDE-03 | C02 | Côté Orion, la leaf gateway est autorisée par le profil | IDE-03-P10, IDE-03-P12 |  |
| IDE-03 | C03 | et la transaction se lie à la leaf exacte employée | IDE-03-P09, IDE-03-P11, IDE-03-P13 |  |
| IDE-03 | C04 | Inclure le chevauchement | IDE-03-P04, IDE-03-P08, IDE-03-P15 | Atteignabilité du chevauchement : IDE-03-E02. |
| IDE-03 | C05 | et le retrait des identités côté v5 | IDE-03-P02, IDE-03-P03, IDE-03-P05, IDE-03-P06, IDE-03-P07, IDE-03-P14 | D-12 : P05 à P07 ; retrait côté Orion : P14. |
| IDE-04 | C01 | Le certificat PQ vérifie la version, le rôle | IDE-04-P01, IDE-04-P02 |  |
| IDE-04 | C02 | la série | IDE-04-P03 |  |
| IDE-04 | C03 | l'ancre | IDE-04-P04, IDE-04-P11 | P11 : réserve N-3, profil du registre. |
| IDE-04 | C04 | l'identité liée | IDE-04-P05 |  |
| IDE-04 | C05 | la fenêtre de validité | IDE-04-P06, IDE-04-P07, IDE-04-P10 | AMB-22, AMB-96. |
| IDE-04 | C06 | et la forme des clés | IDE-04-P08 |  |
| IDE-04 | C07 | L'empreinte canonique fait foi | IDE-04-P09, IDE-04-P11 |  |
| FIL-01 | C01 | Le décodage applique les tailles | FIL-01-P01, FIL-01-P04 |  |
| FIL-01 | C02 | représentations et champs autorisés | FIL-01-P02, FIL-01-P03, FIL-01-P08 |  |
| FIL-01 | C03 | ainsi que les contrôles cryptographiques d'entrée | FIL-01-P05 | CT-52. |
| FIL-01 | C04 | Les versions, modes, représentations et champs incompatibles sont rejetés | FIL-01-P06, FIL-01-P07 |  |
| FIL-01 | C05 | avant mutation du slot | FIL-01-P09 | Énoncé d'état distinct des énoncés de fonction. |
| FIL-02 | C01 | Les octets authentifiés distinguent les objets | FIL-02-P01, FIL-02-P02, FIL-02-P07 |  |
| FIL-02 | C02 | et les versions | FIL-02-P03 |  |
| FIL-02 | C03 | Les longueurs, champs optionnels et règles de canonisation empêchent deux objets de sens différent d'être vérifiés comme un même objet | FIL-02-P04, FIL-02-P05, FIL-02-P06 | Domaine de l'injectivité : objets bien formés d'une même version. |
| FIL-03 | C01 | Orion refuse un délai de confirmation hors de `[1, 45]` secondes | FIL-03-P01, FIL-03-P06 |  |
| FIL-03 | C02 | et une durée de PSK incompatible avec le mode | FIL-03-P02, FIL-03-P03 |  |
| FIL-03 | C03 | même dans une réponse correctement signée | FIL-03-P01, FIL-03-P02, FIL-03-P03 | Profil ADV-G-MLDSA. |
| FIL-03 | C04 | Les champs propres au mode sont mutuellement exclusifs | FIL-03-P04, FIL-03-P05 |  |
| AUT-01 | C01 | La requête engage la transaction | AUT-01-P01, AUT-01-P07, AUT-01-P08, AUT-01-P20 |  |
| AUT-01 | C02 | le challenge | AUT-01-P02 |  |
| AUT-01 | C03 | le mode | AUT-01-P01, AUT-01-P20 |  |
| AUT-01 | C04 | le matériel de clé | AUT-01-P03 |  |
| AUT-01 | C05 | les deux identités WireGuard | AUT-01-P04, AUT-01-P05 |  |
| AUT-01 | C06 | la gateway attendue | AUT-01-P05, AUT-01-P09, AUT-01-P17, AUT-01-P19 | P09 : choix d'Orion ; P19 : RPL-09. |
| AUT-01 | C07 | et les certificats visés | AUT-01-P06, AUT-01-P05 |  |
| AUT-01 | C08 | La réponse correspond à la requête | AUT-01-P10, AUT-01-P15, AUT-01-P16, AUT-01-P18, AUT-01-P19 |  |
| AUT-01 | C09 | et engage notamment le ciphertext | AUT-01-P13, AUT-01-P21 |  |
| AUT-01 | C10 | le mode | AUT-01-P11 |  |
| AUT-01 | C11 | les identités | AUT-01-P12 |  |
| AUT-01 | C12 | et les délais signés | AUT-01-P14, AUT-01-P21 |  |
| AUT-02 | C01 | Confirmation et commit correspondent à la même transaction et au même challenge | AUT-02-P01, AUT-02-P02, AUT-02-P07, AUT-02-P08, AUT-02-P09 |  |
| AUT-02 | C02 | avec le signataire | AUT-02-P03, AUT-02-P10 |  |
| AUT-02 | C03 | et le domaine attendus | AUT-02-P04, AUT-02-P11 |  |
| AUT-02 | C04 | Relier ces garanties aux messages précédents | AUT-02-P05, AUT-02-P07 |  |
| AUT-02 | C05 | et à la génération courante du slot | AUT-02-P06, AUT-02-P12 |  |
| AUT-03 | C01 | Orion installe le candidat | AUT-03-P02, AUT-03-P03 |  |
| AUT-03 | C02 | et obtient le handshake attendu | AUT-03-P04, AUT-03-P05, AUT-03-P09 | La preuve par handshake appartient à ETAT-03 : voir la frontière. |
| AUT-03 | C03 | avant d'envoyer la confirmation | AUT-03-P01 |  |
| AUT-03 | C04 | Il déclare la négociation terminée après vérification du commit | AUT-03-P06, AUT-03-P07, AUT-03-P08 | D-47. |
<!-- END:couverture -->

## Propriétés

<!-- BEGIN:proprietes -->
### IDE-01

#### IDE-01-P01 : Une session acceptée par la gateway est en TLS 1.3 avec l'ALPN v5.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-10. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ tlsver(s) = tls13 ∧ alpn(s) = alpn_v5
```

- Portée : une gateway, une connexion.
- Trace nominale : Une connexion authentifiée avec tlsver tls13 et alpn alpn_v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée en TLS 1.2 ou sous un autre ALPN : la configuration serveur accepte une autre version ou un autre protocole applicatif.
- Mutation : Le serveur autorise TLS 1.2 ou retire la contrainte ALPN. Attendu : IDE-01-P01 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:339`, `crates/aether-key-negotiation/src/endpoint.rs:344`). Le serveur n'annonce que TLS 1.3 ; l'ALPN est posé deux lignes plus bas.

#### IDE-01-P02 : Une session acceptée par Orion est en TLS 1.3 avec l'ALPN v5.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-10. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ tlsver(s) = tls13 ∧ alpn(s) = alpn_v5
```

- Portée : une gateway, une connexion.
- Trace nominale : Une connexion authentifiée côté Orion avec tlsver tls13 et alpn alpn_v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion que le client Orion termine en TLS 1.2 ou sous un autre ALPN.
- Mutation : Le client autorise TLS 1.2 ou retire l'ALPN. Attendu : IDE-01-P02 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:446`, `crates/aether-key-negotiation/src/endpoint.rs:451`). Le client n'annonce que TLS 1.3, puis son ALPN.

#### IDE-01-P03 : La gateway n'accepte ni reprise de session ni données 0-RTT.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-06. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ ¬resumed(s) ∧ early_bytes(s) = 0 ∧ tickets_sent(s) = 0
```

- Portée : une gateway, deux connexions successives du même client.
- Trace nominale : Une connexion authentifiée par une poignée de main complète, sans billet ni donnée anticipée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée par reprise, ou portant des octets 0-RTT : tickets émis, early data autorisé.
- Mutation : La gateway émet des billets TLS 1.3 et autorise des octets 0-RTT. Attendu : IDE-01-P03 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:350`, `crates/aether-key-negotiation/src/endpoint.rs:351`). Les billets sont désactivés et la taille des données anticipées est nulle.

#### IDE-01-P04 : Orion refuse de reprendre une session TLS.

Natures : Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-06. Lots porteurs : RUST-10.
Contrat : §4.1.
Adversaire : ADV-NET. Obtient : sans objet : propriété de configuration du point d'extrémité. Présente : sans objet : propriété de configuration du point d'extrémité.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ ¬resumed(s) ∧ early_bytes(s) = 0
```

- Portée : une gateway, deux connexions successives d'Orion.
- Trace nominale : Une connexion authentifiée côté Orion par poignée de main complète.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion qu'Orion termine par reprise : le magasin de sessions du client est actif.
- Mutation : Le client réactive la reprise. Attendu : IDE-01-P04 contredite ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/endpoint.rs:456`). La reprise est désactivée sur le client.

#### IDE-01-P05 : La gateway n'authentifie un client que sous les CA et l'état de confiance en vigueur à l'ouverture.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-07. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-TLS, ADV-NET. Obtient : ADV-C-TLS : la clé TLS du client lui permet d'ouvrir une connexion ; ADV-NET : copie les messages. Présente : ouvre la connexion avec le certificat du client ; ne présente aucune requête signée.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ⇒ ∃ j,snap. GatewayTrustStateRead(s,pt_conn,snap)@j ∧ j < i ∧ tls_chain_ok(fp,snap)
```

- Portée : une gateway, un client, une rotation de CA-TLS.
- Trace nominale : Lecture de l'état de confiance à l'ouverture, puis authentification d'une chaîne valable sous cet état.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée dont la chaîne ne se vérifie sous aucun instantané lu : certificat sous une CA retirée, ou vérificateur configuré une fois pour toutes.
- Mutation : La gateway garde le vérificateur du démarrage et ne relit pas l'état de confiance. Attendu : IDE-01-P05 contredite après une rotation de CA-TLS ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P06 : La gateway n'authentifie jamais une identité TLS dont la révocation a pris effet.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-TLS. Obtient : la clé TLS du client révoqué (ou l'ancien certificat) ; l'adversaire détient la clé après la révocation. Présente : reconnexion avec l'ancien certificat, sans reprise (P03).

```text
∀ s,fp,sd,e,x,i,j. ChannelAuthenticatedAtGateway(s,fp,sd)@i ∧ TrustRevocationDecided(fp,e,x)@j ∧ j < i ∧ x ≤ τ(i) ⇒ ⊥
```

- Portée : une gateway, un client révoqué puis une nouvelle connexion.
- Trace nominale : Aucune trace : la révocation précède la connexion et la connexion est refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E02.
- Réfutation : Une connexion authentifiée avec une empreinte révoquée dont la date d'effet est passée : le vérificateur ignore la révocation (aucune liste de révocation TLS lue dans le code).
- Mutation : La gateway n'applique pas la décision de révocation à l'ouverture de connexion. Attendu : IDE-01-P06 contredite ; IDE-01-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P07 : Orion n'authentifie la gateway que sous le nom du profil.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS, ADV-NET. Obtient : ADV-G-TLS : la clé TLS d'une autre gateway sous la même CA (ou la sienne) ; ADV-NET : redirection du trafic. Présente : termine la connexion d'Orion avec un certificat de gateway portant un autre nom.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ san(gfp) = srvname(prof(s))
```

- Portée : un profil, une gateway.
- Trace nominale : Une connexion dont la feuille porte le nom du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée dont la feuille porte un autre nom : le client vérifie la chaîne sans le nom.
- Mutation : Le client vérifie la chaîne sans comparer le nom. Attendu : IDE-01-P07 contredite ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P08 : Avec un état de confiance, la feuille TLS de la gateway est une racine de l'état lu, jamais l'épinglage d'enrôlement.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS, ADV-TRUST. Obtient : ADV-G-TLS : la clé TLS d'une ancienne feuille ; ADV-TRUST : l'état de confiance change entre deux connexions. Présente : termine la connexion d'Orion avec l'ancienne feuille.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,snap. OrionTrustStateRead(prof(s),pt_conn,snap)@j ∧ j < i ∧ gfp ∈ tls_roots(snap)
```

- Portée : un profil avec état de confiance, un renouvellement de la feuille.
- Trace nominale : Lecture de l'état, puis connexion dont la feuille est une racine de l'état.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion qui authentifie la feuille d'enrôlement alors que l'état de confiance l'écarte.
- Mutation : Le client retombe sur l'épinglage d'enrôlement quand l'état ne contient pas la feuille. Attendu : IDE-01-P08 contredite après renouvellement de la feuille ; IDE-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:385`). Les racines viennent de l'état de confiance quand il existe, sinon de l'épinglage d'enrôlement.

#### IDE-01-P09 : Orion refuse une gateway quand l'état de confiance est illisible ou révoque la feuille.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-TRUST, ADV-G-TLS. Obtient : ADV-TRUST : l'état de confiance est corrompu ou révoque la feuille ; ADV-G-TLS : la clé de la feuille révoquée. Présente : termine la connexion avec la feuille révoquée.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ has_trust_state(prof(s)) ⇒ ∃ j,snap. OrionTrustStateRead(prof(s),pt_conn,snap)@j ∧ j < i ∧ readable(snap) ∧ ¬revoked(gfp,snap)
```

- Portée : un profil avec état de confiance.
- Trace nominale : Lecture d'un état lisible, feuille non révoquée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Une connexion authentifiée sur un état illisible ou qui révoque la feuille.
- Mutation : Le client traite l'état illisible comme absent et se rabat sur l'épinglage. Attendu : IDE-01-P09 contredite ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P10 : Un profil sans état de confiance n'authentifie que son épinglage d'enrôlement.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-07. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS. Obtient : la clé TLS d'une autre feuille de la même CA. Présente : termine la connexion d'Orion avec cette feuille.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ ¬has_trust_state(prof(s)) ⇒ gfp = enrol_pin(prof(s))
```

- Portée : un profil sans état de confiance.
- Trace nominale : Connexion dont la feuille est l'épinglage d'enrôlement.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E03.
- Réfutation : Une connexion qui authentifie une feuille autre que l'épinglage : le client accepte toute feuille sous la CA du profil.
- Mutation : Le client accepte toute feuille signée par la CA d'enrôlement. Attendu : IDE-01-P10 contredite ; IDE-01-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P11 : Orion ne termine pas avec une gateway usurpée sur la seule clé TLS de la gateway.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-29. Lots porteurs : TAM-02.
Contrat : §13 étape 7, §17.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway ; ADV-G-MLDSA : la clé ML-DSA de la gateway. Présente : ADV-G-TLS : termine la connexion d'Orion avec la feuille ; ADV-G-MLDSA : présente des messages signés sur une connexion qu'il ne peut pas terminer.

```text
∀ t,s0,c,g,i,j. OrionDeclaredUp(t)@j ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@i ⇒ ∃ p,gen,m,k. CommitSigned(p,t,c,gen,m;g)@k ∧ k < i ∧ g = gw(prof(s0))
```

- Portée : un profil, une gateway, un adversaire qui termine la connexion.
- Trace nominale : Une négociation terminée dont le commit a été signé par la gateway du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Orion déclare Up sans commit signé par la gateway du profil : l'adversaire avec la clé TLS de la gateway termine la connexion, répond sans clé ML-DSA, et Orion accepte.
- Mutation : Orion ne vérifie plus la signature du commit. Attendu : IDE-01-P11 contredite sous ADV-G-TLS ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P12 : Un canal authentifié côté Orion est terminé par la gateway du profil.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-06. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-MLDSA. Obtient : la clé ML-DSA de la gateway ; pas sa clé TLS. Présente : tente de répondre sur la connexion d'Orion sans la terminer.

```text
∀ s,gfp,a,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ⇒ ∃ fp,sd,j. ChannelAuthenticatedAtGateway(s,fp,sd)@j ∧ gw_of(s) = gw(prof(s))
```

- Portée : un profil, une gateway.
- Trace nominale : Une même connexion authentifiée aux deux bouts, terminée par la gateway du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Un canal authentifié côté Orion sans authentification correspondante côté gateway : une connexion terminée par un tiers qui détient la clé ML-DSA mais non la clé TLS.
- Mutation : Orion accepte une feuille sans clé privée correspondante (vérification de signature de la poignée de main retirée). Attendu : IDE-01-P12 contredite ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-P13 : Un canal authentifié côté gateway est ouvert par un Orion qui détient la clé TLS du client.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-08. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-MLDSA, ADV-C-WG. Obtient : ADV-C-MLDSA : la clé ML-DSA du client ; ADV-C-WG : la clé WireGuard du client. Présente : tente d'ouvrir un canal sans clé TLS du client.

```text
∀ s,fp,sd,i. ChannelAuthenticatedAtGateway(s,fp,sd)@i ∧ honnete(owner(fp,i)) ⇒ ∃ pr,r,n,j. OrionNegotiationStarted(pr,r,n)@j ∧ j < i ∧ tlsfp(pr) = fp
```

- Portée : un client, une gateway.
- Trace nominale : Une négociation démarrée par Orion avant l'authentification du client.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-01-E01.
- Réfutation : Un canal authentifié sans démarrage d'Orion correspondant : l'adversaire avec la seule clé ML-DSA du client obtient une authentification de canal.
- Mutation : La gateway accepte une signature ML-DSA en place du certificat TLS client. Attendu : IDE-01-P13 contredite sous ADV-C-MLDSA ; IDE-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-01-E01 : Une session v5 nominale : canal mutuel, état de confiance lu, négociation terminée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-06. Lots porteurs : TAM-02, RUST-10.
Contrat : §4.1, §3.3.
Adversaire : ADV-NET, ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-C-MLDSA, ADV-C-WG, ADV-TRUST. Obtient : aucun objet adverse : trace nominale, atteignable sous chaque profil qui n'agit pas. Présente : aucun.

```text
∃ s,fp,sd,gfp,pa,sn,sn2,pr,r,n,p,t,c0,gen,m,g,a,b,c,d,e,f,h,k. ChannelAuthenticatedAtGateway(s,fp,sd)@a ∧ ChannelAuthenticatedAtOrion(s,gfp,pa)@b ∧ GatewayTrustStateRead(s,pt_conn,sn)@c ∧ OrionTrustStateRead(pr,pt_conn,sn2)@d ∧ OrionNegotiationStarted(pr,r,n)@e ∧ CommitSigned(p,t,c0,gen,m;g)@f ∧ CommitVerifiedByOrion(t,accepted;s,c0,g)@h ∧ OrionDeclaredUp(t)@k ∧ e < a ∧ a < f ∧ f < h ∧ h < k
```

- Portée : une gateway, un client, une session honnête.
- Trace nominale : 1. OrionNegotiationStarted ; 2. ChannelAuthenticatedAtOrion et ChannelAuthenticatedAtGateway sur la même connexion ; 3. GatewayTrustStateRead et OrionTrustStateRead à l'ouverture ; 4. CommitSigned ; 5. CommitVerifiedByOrion ; 6. OrionDeclaredUp.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-01-E02 : Une identité révoquée est refusée à l'ouverture après la décision de révocation.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-29. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-C-TLS. Obtient : la clé TLS du client révoqué. Présente : reconnexion avec l'ancien certificat.

```text
∃ s,fp,sd,e,x,i,j. TrustRevocationDecided(fp,e,x)@j ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@i ∧ i < j ∧ x ≤ τ(j)
```

- Portée : un client, une révocation.
- Trace nominale : 1. ChannelAuthenticatedAtGateway avant la décision ; 2. TrustRevocationDecided avec effet immédiat ; la reconnexion refusée n'émet aucun ChannelAuthenticatedAtGateway.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-01-E03 : Un profil sans état de confiance authentifie son épinglage d'enrôlement.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-29, MEN-07. Lots porteurs : TAM-02.
Contrat : §3.3.
Adversaire : ADV-G-TLS. Obtient : la clé TLS de la feuille d'enrôlement. Présente : connexion nominale.

```text
∃ s,gfp,a,pr,i. ChannelAuthenticatedAtOrion(s,gfp,a)@i ∧ ¬has_trust_state(pr) ∧ gfp = enrol_pin(pr) ∧ pr = prof(s)
```

- Portée : un profil antérieur au §19.
- Trace nominale : 1. ChannelAuthenticatedAtOrion sur la feuille d'enrôlement, profil sans état de confiance.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### IDE-02

#### IDE-02-P01 : Toute émission de challenge est précédée de la résolution de l'empreinte TLS en un pair.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TLA-08.
Contrat : §5.3, §13 étape 3.
Adversaire : ADV-C-TLS, ADV-NET. Obtient : ADV-C-TLS : un certificat valable sous la CA mais non admis, ou admis à un autre pair ; ADV-NET : copie les messages. Présente : ouvre une connexion et demande un challenge.

```text
∀ g,s,c,b,p,i. ChallengeIssued(g,s,c,b,p)@i ⇒ ∃ fp,j. TlsFingerprintResolved(s,fp,p)@j ∧ j < i
```

- Portée : une gateway, deux pairs, un client inconnu.
- Trace nominale : Résolution de l'empreinte du client en p, puis émission du challenge pour p.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Un ChallengeIssued sans résolution antérieure, ou pour un pair différent de celui résolu : le challenge est émis avant la recherche du pair.
- Mutation : La gateway émet le challenge avant de résoudre l'empreinte TLS. Attendu : IDE-02-P01 contredite ; IDE-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:357`). La résolution précède la création du challenge dans handle_connection.

#### IDE-02-P02 : Une empreinte TLS appartient à un seul pair à l'admission, génération active et suivante comprises.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis qui demande l'admission avec le certificat d'un autre. Présente : demande d'admission ou de rechargement.

```text
∀ w,w',f,q,q',gn,gn',fl,fl',ka,ka',re,re',i,j. PeerAdmitted(w,f,q,gn,fl,ka,re)@i ∧ PeerAdmitted(w',f,q',gn',fl',ka',re')@j ∧ i < j ∧ ¬(∃ k,x,rv,rm,ad,sr. i < k ∧ k < j ∧ (PeerRemoveIssued(w,x)@k ∨ (NetworkConfigReloaded(rv,rm,ad,sr)@k ∧ w ∈ rm))) ⇒ w = w'
```

- Portée : une gateway, trois pairs, une génération suivante.
- Trace nominale : Deux admissions de pairs distincts sous des empreintes TLS distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Deux admissions sans retrait intermédiaire avec la même empreinte TLS pour deux pairs : la comparaison d'unicité ignore la génération suivante.
- Mutation : Le contrôle d'unicité ne compare pas les empreintes de la génération suivante. Attendu : IDE-02-P02 contredite par une admission de la génération suivante identique à celle d'un autre pair ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P03 : Une empreinte PQ appartient à un seul pair à l'admission, génération active et suivante comprises.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis qui demande l'admission avec la leaf PQ d'un autre. Présente : demande d'admission ou de rechargement.

```text
∀ w,w',f,f',q,gn,gn',fl,fl',ka,ka',re,re',i,j. PeerAdmitted(w,f,q,gn,fl,ka,re)@i ∧ PeerAdmitted(w',f',q,gn',fl',ka',re')@j ∧ i < j ∧ ¬(∃ k,x,rv,rm,ad,sr. i < k ∧ k < j ∧ (PeerRemoveIssued(w,x)@k ∨ (NetworkConfigReloaded(rv,rm,ad,sr)@k ∧ w ∈ rm))) ⇒ w = w'
```

- Portée : une gateway, trois pairs, une génération suivante.
- Trace nominale : Deux admissions de pairs distincts sous des empreintes PQ distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Deux admissions sans retrait intermédiaire avec la même empreinte PQ pour deux pairs.
- Mutation : Le contrôle d'unicité ne porte que sur les empreintes TLS. Attendu : IDE-02-P03 contredite ; IDE-02-P02 reste établie.
- Rust : examinée à `f9555c87` (`crates/aether/src/config.rs:1008`). Le contrôle d'unicité de la configuration compare séparément les empreintes TLS et PQ.

#### IDE-02-P04 : Un rechargement de la configuration ne laisse jamais deux pairs partager une empreinte.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis dont l'entrée rechargée reprend l'empreinte d'un autre. Présente : fichier de configuration rechargé.

```text
∀ rv,rm,ad,sr,i. NetworkConfigReloaded(rv,rm,ad,sr)@i ⇒ unique_fps(peers_after(rv))
```

- Portée : une gateway, un rechargement à chaud.
- Trace nominale : Un rechargement sans doublon d'empreinte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01, IDE-02-E02.
- Réfutation : Un rechargement réussi après lequel deux pairs vivants partagent une empreinte TLS ou PQ, active ou suivante.
- Mutation : Le rechargement ne revérifie que les pairs ajoutés contre eux-mêmes, non contre les pairs conservés. Attendu : IDE-02-P04 contredite ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P05 : Un démarrage de la gateway ne charge jamais deux pairs sous une même empreinte.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER. Obtient : ADV-PEER : un pair admis dont l'entrée persistée répète une empreinte (édition locale). Présente : redémarrage de la gateway.

```text
∀ pr,b,i. ProcessStarted(pr,b)@i ∧ pr = gateway_proc ⇒ unique_fps(loaded_peers(b))
```

- Portée : une gateway, un démarrage sur configuration à doublon.
- Trace nominale : Un démarrage dont la configuration ne répète aucune empreinte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Un démarrage sur une configuration qui répète une empreinte TLS ou PQ (le chargement initial ne contrôle pas l'unicité).
- Mutation : Le chargement initial retire le contrôle d'unicité et ne le garde qu'au rechargement. Attendu : IDE-02-P05 contredite ; IDE-02-P04 reste établie.
- Rust : examinée à `f9555c87` (`crates/aether/src/config.rs:1008`, `crates/aether/src/config.rs:1066`). La validation des identités des pairs refuse un doublon par genre d'empreinte.

#### IDE-02-P06 : Un rechargement refusé ne change pas l'ensemble des pairs vivants.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-FAULT. Obtient : ADV-FAULT : l'échec du rechargement est le défaut subi. Présente : fichier rechargé.

```text
∀ r,pa,i. NetworkConfigReloadFailed(r,pa)@i ⇒ live_peers_after(i) = live_peers_before(i)
```

- Portée : une gateway, un rechargement à doublon.
- Trace nominale : Un rechargement refusé qui laisse les pairs vivants inchangés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E02.
- Réfutation : Un rechargement refusé après lequel un pair a été ajouté ou retiré : application partielle avant le refus.
- Mutation : Le rechargement applique les ajouts puis refuse à la première vérification d'unicité. Attendu : IDE-02-P06 contredite ; IDE-02-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P07 : L'empreinte TLS résolue désigne le seul pair qui la détient, jamais un champ de la requête.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02.
Contrat : §5.3.
Adversaire : ADV-C-TLS, ADV-PEER. Obtient : ADV-C-TLS : la clé TLS d'un pair admis ; ADV-PEER : ses propres clés. Présente : ouvre une connexion et déclare dans la requête la clé WireGuard d'un autre pair.

```text
∀ s,fp,p,i. TlsFingerprintResolved(s,fp,p)@i ⇒ p ≠ none ∧ p = owner(fp,i)
```

- Portée : une gateway, deux pairs.
- Trace nominale : Résolution de l'empreinte d'un pair admis en ce pair.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Une résolution qui désigne un pair différent du propriétaire de l'empreinte, ou un pair pour une empreinte inconnue.
- Mutation : La gateway recherche le pair par la clé WireGuard déclarée de la requête. Attendu : IDE-02-P07 contredite ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-P08 : La clé WireGuard déclarée par la requête acceptée est celle du pair résolu.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TAM-07.
Contrat : §5.3, §13 étape 4 rang 5.
Adversaire : ADV-PEER, ADV-C-TLS. Obtient : ADV-PEER : sa propre requête signée déclarant la clé WireGuard d'un autre pair ; ADV-C-TLS : seulement la connexion. Présente : la requête signée par le pair malveillant sur sa propre connexion.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,pr,i,j. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ TlsFingerprintResolved(s,fp,pr)@j ⇒ cwg(req) = pr
```

- Portée : une gateway, deux pairs.
- Trace nominale : Requête déclarant la clé WireGuard du pair résolu, acceptée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01, IDE-02-E03.
- Réfutation : Une acceptation dont la clé déclarée diffère du pair résolu : la gateway ne compare pas, ou compare à la clé du certificat PQ.
- Mutation : La gateway retire la comparaison de la clé WireGuard déclarée au pair résolu. Attendu : IDE-02-P08 contredite ; IDE-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether-key-negotiation/src/server.rs:525`). La comparaison avec le pair résolu précède la préparation.

#### IDE-02-P09 : Un commit signé pour un pair l'est sur la connexion de l'empreinte TLS de ce pair.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TAM-07.
Contrat : §5.3, §17.
Adversaire : ADV-C-TLS, ADV-C-WG, ADV-PEER. Obtient : ADV-C-TLS : la clé TLS d'un pair ; ADV-C-WG : sa clé WireGuard ; ADV-PEER : ses propres clés. Présente : une requête sur une connexion dont l'empreinte appartient à un autre pair.

```text
∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ owner(fp,j) = p
```

- Portée : une gateway, deux pairs, un adversaire détenant la clé TLS d'un pair.
- Trace nominale : Commit signé pour p sur la connexion de l'empreinte de p.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-02-E01.
- Réfutation : Un commit signé pour p sur la connexion dont l'empreinte appartient à q ≠ p.
- Mutation : La gateway lie le slot à la clé déclarée sans comparer au propriétaire de l'empreinte. Attendu : IDE-02-P09 contredite ; IDE-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-02-E01 : Un pair admis ouvre une connexion, est résolu, reçoit un challenge, obtient un commit ; chargement, rechargement et retrait nominaux.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-06. Lots porteurs : TAM-02, TAM-07, TLA-08.
Contrat : §5.3, §3.3.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-FAULT, ADV-C-WG. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,s,c,b,p,fp,sd,q,gn,fl,ka,re,t,m,tgt,ts,req,gen,rv,rm,ad,sr,r2,pa,w,pt,a,r,h,d,e,f,z,y,x,v. ChallengeIssued(g,s,c,b,p)@a ∧ TlsFingerprintResolved(s,fp,p)@r ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@h ∧ PeerAdmitted(p,fp,q,gn,fl,ka,re)@d ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@e ∧ CommitSigned(p,t,c,gen,m;g)@f ∧ ProcessStarted(gateway_proc,b)@z ∧ NetworkConfigReloaded(rv,rm,ad,sr)@y ∧ NetworkConfigReloadFailed(r2,pa)@x ∧ PeerRemoveIssued(w,pt)@v ∧ w ≠ p ∧ z < d ∧ d < r ∧ r < a ∧ a < e ∧ e < f
```

- Portée : une gateway, deux pairs.
- Trace nominale : 1. ProcessStarted ; 2. PeerAdmitted ; 3. TlsFingerprintResolved ; 4. ChallengeIssued ; 5. ChannelAuthenticatedAtGateway ; 6. RequestAccepted ; 7. CommitSigned ; NetworkConfigReloaded, NetworkConfigReloadFailed et PeerRemoveIssued en marge.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-02-E02 : Un rechargement avec doublon d'empreinte est refusé, puis un rechargement valide réussit.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-27, MEN-28. Lots porteurs : TLA-08.
Contrat : §3.3.
Adversaire : ADV-PEER, ADV-FAULT. Obtient : ADV-PEER : l'entrée en doublon. Présente : fichier rechargé.

```text
∃ r2,pa,rv,rm,ad,sr,x,y. NetworkConfigReloadFailed(r2,pa)@x ∧ NetworkConfigReloaded(rv,rm,ad,sr)@y ∧ x < y ∧ dup_fps(config_text(r2))
```

- Portée : une gateway, deux pairs, un fichier à doublon.
- Trace nominale : 1. NetworkConfigReloadFailed (doublon) ; 2. NetworkConfigReloaded (corrigé).
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-02-E03 : Une requête déclarant la clé d'un autre pair est refusée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-06, MEN-27. Lots porteurs : TAM-02, TAM-07.
Contrat : §5.3.
Adversaire : ADV-PEER, ADV-C-TLS. Obtient : ADV-PEER : sa requête déclarant la clé d'un autre pair. Présente : sur sa propre connexion.

```text
∃ s,t,fp,pr,code,why,r,l,j. TlsFingerprintResolved(s,fp,pr)@j ∧ RequestReceived(s,t)@r ∧ RequestRejected(s,wireguard_key,code,why)@l ∧ j < r ∧ r < l ∧ declared_wg(s,t) ≠ pr
```

- Portée : une gateway, deux pairs.
- Trace nominale : 1. TlsFingerprintResolved ; 2. RequestReceived ; 3. RequestRejected pour clé déclarée différente.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### IDE-03

#### IDE-03-P01 : TLS et PQ d'une requête acceptée appartiennent à une même admission du pair.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-09, TLA-08.
Contrat : §3.3.
Adversaire : ADV-C-TLS, ADV-PEER. Obtient : ADV-C-TLS : la clé TLS de la génération N ; ADV-PEER : ses propres clés des deux générations. Présente : une requête signée sous la PQ N+1 sur la connexion TLS N.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ ∃ gn,fl,ka,re,j. PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ j < i
```

- Portée : une gateway, un pair, deux générations.
- Trace nominale : Admission (p,fp,q), requête portant la feuille q sur la connexion fp.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E02.
- Réfutation : Une requête acceptée dont l'empreinte TLS et l'empreinte PQ n'appartiennent pas à une même admission : TLS de la génération N, PQ de la génération N+1.
- Mutation : La gateway vérifie l'empreinte TLS et l'empreinte PQ contre deux ensembles indépendants. Attendu : IDE-03-P01 contredite par un mélange de générations ; IDE-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/certificates/state/client_identity.rs:486`). La paire est résolue sur l'identité du client (génération active ou suivante dès l'activation).

#### IDE-03-P02 : Une requête n'est jamais acceptée sous une génération cliente retirée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §7.3 de ROTATION-CERTIFICATS.
Adversaire : ADV-C-TLS, ADV-TRUST. Obtient : ADV-C-TLS : la clé TLS de l'ancienne génération ; ADV-TRUST : la rotation décidée. Présente : une requête signée avec l'ancienne génération après not_after.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k,na,k2. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ ¬(TrustGenerationRetired(client,gen_of(cfp(req)),na)@k2 ∧ k2 < i ∧ na ≤ τ(i))
```

- Portée : une gateway, un pair, une rotation.
- Trace nominale : Acceptation sous la génération courante avant not_after.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E02.
- Réfutation : Une acceptation sous une génération retirée à not_after : la gateway admet l'empreinte de la configuration persistée, non mise à jour à la rotation.
- Mutation : La gateway retombe sur les empreintes de network.toml quand le registre ne résout plus l'identité. Attendu : IDE-03-P02 contredite pour la génération d'enrôlement retirée ; IDE-03-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P03 : Une requête n'est jamais acceptée avec une empreinte révoquée dont la décision a pris effet.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §3.4.
Adversaire : ADV-C-TLS, ADV-TRUST. Obtient : ADV-C-TLS : la clé TLS de l'identité révoquée ; ADV-TRUST : la décision de révocation. Présente : reconnexion et requête avec l'identité révoquée.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k,e,x,j2. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ (TrustRevocationDecided(fp,e,x)@j2 ∨ TrustRevocationDecided(cfp(req),e,x)@j2) ∧ j2 < i ∧ x ≤ τ(i) ⇒ ⊥
```

- Portée : une gateway, un pair, une révocation.
- Trace nominale : Aucune trace : la révocation précède et la requête est refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E03.
- Réfutation : Une requête acceptée après l'effet d'une révocation de l'empreinte TLS ou PQ : la révocation n'est pas relue à la requête.
- Mutation : La gateway ne consulte pas les révocations à la requête. Attendu : IDE-03-P03 contredite ; IDE-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P04 : Une génération suivante n'est admise qu'à partir de son activation.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-09, TLA-08.
Contrat : §4.1 et §7.3 de ROTATION-CERTIFICATS.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS (ou PQ) de la génération suivante avant son activation. Présente : une requête sous la génération suivante avant activation_at.

```text
∀ g,p,s,c,t,m,tgt,ts,req,fp,sd,i,k,act,j2. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ is_active(p,gen_of(cfp(req)),i) ∨ (ClientGenerationAdmissionActivated(p,gen_of(cfp(req)),act)@j2 ∧ j2 < i ∧ act ≤ τ(i))
```

- Portée : une gateway, un pair, une rotation.
- Trace nominale : Acceptation sous la génération active, puis sous la suivante après activation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E02.
- Réfutation : Une acceptation sous la génération suivante avant activation_at.
- Mutation : La gateway admet la génération suivante dès l'engagement. Attendu : IDE-03-P04 contredite ; IDE-03-E02 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/certificates/state/client_identity.rs:486`). La génération suivante n'est appariée qu'à partir de son activation.

#### IDE-03-P05 : La confiance du client est relue avant la signature du commit, sur l'état courant.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TLA-08.
Contrat : §3.3, §11.2 étape 4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS de l'identité révoquée entre la requête et le commit. Présente : la confirmation signée avant la révocation, présentée après.

```text
∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,fp,sd,i,k,j. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ⇒ ∃ l,snap. GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < l ∧ l < i ∧ client_trusted(snap,p,fp,cfp(req))
```

- Portée : une gateway, un pair révoqué entre requête et commit.
- Trace nominale : Lecture de l'état de confiance au commit, confiance du client vérifiée sur cet instantané.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E03.
- Réfutation : Un commit signé sans nouvelle lecture entre la requête et la signature : la confiance du client n'est évaluée qu'à la requête.
- Mutation : La gateway ne relit pas la confiance du client au commit. Attendu : IDE-03-P05 contredite si la révocation tombe entre requête et commit ; IDE-03-E03 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:688`, `crates/heliosd/src/key_negotiation/protocol.rs:700`). La confirmation relit la confiance du client avant le plancher et la signature du commit.

#### IDE-03-P06 : Un commit n'est jamais signé sous une génération retirée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §7.3 de ROTATION-CERTIFICATS, §11.2.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé de l'ancienne génération. Présente : la confirmation signée sous l'ancienne génération, présentée après not_after.

```text
∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,i,k,na,k2. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ∧ TrustGenerationRetired(client,gen_of(cfp(req)),na)@k2 ∧ k2 < i ∧ na ≤ τ(i) ⇒ ⊥
```

- Portée : une gateway, un pair, une rotation franchie entre requête et commit.
- Trace nominale : Aucune trace : la génération retirée n'obtient pas de commit.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E03.
- Réfutation : Un commit signé après le retrait définitif de la génération de la requête.
- Mutation : La relecture au commit ne vérifie pas le retrait, seulement la révocation. Attendu : IDE-03-P06 contredite ; IDE-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P07 : Un commit n'est jamais signé avec une empreinte révoquée dont la décision a pris effet.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-07, TLA-08.
Contrat : §3.4, §11.2.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS de l'identité révoquée. Présente : la confirmation avant la révocation, présentée après.

```text
∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,fp,sd,i,k,j,e,x,j2. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@j ∧ (TrustRevocationDecided(fp,e,x)@j2 ∨ TrustRevocationDecided(cfp(req),e,x)@j2) ∧ j2 < i ∧ x ≤ τ(i) ⇒ ⊥
```

- Portée : une gateway, une révocation entre requête et commit.
- Trace nominale : Aucune trace : la révocation avant le commit refuse le commit.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E03.
- Réfutation : Un commit signé après l'effet d'une révocation de l'empreinte TLS ou PQ.
- Mutation : La relecture au commit ne consulte pas les révocations. Attendu : IDE-03-P07 contredite ; IDE-03-P05 reste établie ; IDE-03-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P08 : Orion n'active une génération cliente qu'après son engagement par la gateway.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-09, TLA-08.
Contrat : §7.3 de ROTATION-CERTIFICATS.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : l'état d'Orion et celui de la gateway divergent. Présente : bascule sur l'état d'Orion.

```text
∀ pr,gn,act,i. OrionGenerationSwitched(pr,gn,act)@i ⇒ ∃ ca,j. ClientGenerationCommitted(wgkey(pr),gn,ca)@j ∧ j < i
```

- Portée : un profil, un pair, une rotation.
- Trace nominale : Engagement de la génération par la gateway, puis bascule d'Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E02.
- Réfutation : Une bascule d'Orion sans engagement antérieur de la gateway : Orion bascule à activation_at sans confirmation.
- Mutation : Orion bascule à la date sans attendre l'engagement de la gateway. Attendu : IDE-03-P08 contredite ; IDE-03-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P09 : Orion emploie des feuilles TLS et PQ d'une même génération.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-09, TLA-08.
Contrat : §3.3, §7.1.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : l'état change pendant la bascule. Présente : sans objet : choix local d'Orion.

```text
∀ s,t,m,c0,tgt0,ts0,req0,fp,sd,i,k. RequestSent(s,t,m;c0,tgt0,ts0,req0)@i ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ⇒ gen_of(fp) = gen_of(cfp(req0))
```

- Portée : un profil, un pair, une rotation.
- Trace nominale : Requête de la génération N sur la connexion de la génération N.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E02.
- Réfutation : Une requête émise avec la feuille TLS de N et la feuille PQ de N+1 : Orion lit les deux feuilles à deux instants.
- Mutation : Orion choisit la feuille PQ et la feuille TLS à deux lectures indépendantes. Attendu : IDE-03-P09 contredite pendant la bascule ; IDE-03-P01 reste établie.
- Rust : non_examinée. À établir.

#### IDE-03-P10 : La feuille PQ de la gateway vérifiée par Orion est autorisée par l'état du profil.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-02, TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-G-MLDSA, ADV-TRUST. Obtient : ADV-G-MLDSA : une feuille émise par un détenteur de la clé ML-DSA mais absente de l'état ; ADV-TRUST : l'état change. Présente : une réponse signée par cette feuille, sur un canal qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ j,snap. OrionTrustStateRead(prof(s0),pt_response,snap)@j ∧ j < i ∧ gleaf(resp) ∈ authorised_leaves(snap)
```

- Portée : un profil, une gateway, un renouvellement de la feuille.
- Trace nominale : Lecture de l'état, réponse portant une feuille autorisée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E04.
- Réfutation : Une réponse acceptée dont la feuille est signée par la CA-PQ mais absente de l'état : seule la chaîne est vérifiée.
- Mutation : Orion ne vérifie que la chaîne sous la CA-PQ, sans consulter l'autorisation de la feuille. Attendu : IDE-03-P10 contredite ; IDE-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:309`). Orion calcule ses cibles et ses racines à partir de l'état de confiance du profil.

#### IDE-03-P11 : La réponse acceptée porte la feuille PQ que la requête d'Orion visait.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-02, TAM-09.
Contrat : §7.2, §13 étape 7.
Adversaire : ADV-G-MLDSA, ADV-G-TLS. Obtient : ADV-G-MLDSA : une réponse signée sous une autre feuille autorisée ; ADV-G-TLS : la connexion. Présente : la réponse signée par une autre feuille.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ gleaf(resp) = pqfp_of(tgt0)
```

- Portée : un profil, deux feuilles autorisées.
- Trace nominale : Requête visant la feuille f, réponse portant f.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E01, IDE-03-E04.
- Réfutation : Une réponse acceptée portant une autre feuille autorisée que celle visée : Orion accepte toute feuille autorisée.
- Mutation : Orion accepte toute feuille autorisée au lieu de la feuille visée. Attendu : IDE-03-P11 contredite ; IDE-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P12 : La feuille PQ de la réponse est appariée, dans l'état lu à la vérification, à la feuille TLS de la connexion.

Natures : Authentification, État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-TRUST, ADV-G-TLS. Obtient : ADV-TRUST : une rotation de l'état entre la connexion et la réponse ; ADV-G-TLS : la clé de la feuille TLS retirée. Présente : une réponse sous la paire retirée.

```text
∀ t,to,s0,c,g,resp,gfp,a,i,k. ChannelAuthenticatedAtOrion(s0,gfp,a)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ j,snap. OrionTrustStateRead(prof(s0),pt_response,snap)@j ∧ j < i ∧ pair_authorised(snap,gfp,gleaf(resp))
```

- Portée : un profil, une rotation entre connexion et réponse.
- Trace nominale : Paire (TLS, PQ) autorisée dans l'état lu à la vérification.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E04.
- Réfutation : Une réponse acceptée dont la feuille TLS de la connexion et la feuille PQ ne forment pas une paire autorisée, ou dont l'état a changé depuis la connexion.
- Mutation : Orion lit l'état une fois à la connexion et ne le relit pas à la vérification de la réponse. Attendu : IDE-03-P12 contredite quand la rotation tombe entre la connexion et la réponse ; IDE-03-E04 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:385`). Un instantané de l'état de confiance est lu pour la connexion (cibles et racines).

#### IDE-03-P13 : La requête d'Orion vise la feuille PQ appariée à la feuille TLS qu'il a observée.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : l'état de confiance en chevauchement. Présente : sans objet : requête d'Orion honnête.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,gfp,a,i,k. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@i ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@k ⇒ ∃ j,snap. OrionTrustStateRead(prof(s0),pt_request,snap)@j ∧ j < i ∧ pqfp_of(tgt0) ∈ pq_targets(snap,gfp)
```

- Portée : un profil, deux paires autorisées pendant le chevauchement.
- Trace nominale : Requête visant la feuille PQ appariée à la feuille TLS observée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E04.
- Réfutation : Une requête qui vise la feuille PQ suivante alors que la feuille TLS observée est l'ancienne, sans que l'état ne les apparie.
- Mutation : Orion vise toujours la feuille PQ la plus récente, sans considérer la feuille TLS observée. Attendu : IDE-03-P13 contredite pendant le chevauchement ; IDE-03-E04 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/key_negotiation.rs:309`). Orion calcule ses cibles à partir de la feuille TLS observée.

#### IDE-03-P14 : Orion n'accepte pas de réponse sous une feuille de gateway retirée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TLA-08, TAM-09.
Contrat : §4.1 de ROTATION-CERTIFICATS.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : les clés de la feuille retirée. Présente : une réponse sous la feuille retirée.

```text
∀ t,to,s0,c,g,resp,i,na,k2. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ TrustGenerationRetired(gateway,gleaf(resp),na)@k2 ∧ k2 < i ∧ na ≤ τo(i) ⇒ ⊥
```

- Portée : un profil, une rotation de la feuille gateway.
- Trace nominale : Aucune trace : la feuille retirée est refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E04.
- Réfutation : Une réponse acceptée sous une feuille retirée.
- Mutation : Orion ne relit pas le retrait de la feuille gateway. Attendu : IDE-03-P14 contredite ; IDE-03-E04 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-P15 : L'état d'Orion garde au plus une feuille active et une suivante.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07. Lots porteurs : TLA-08.
Contrat : §3.4.
Adversaire : ADV-TRUST. Obtient : ADV-TRUST : la mise à jour de l'état. Présente : sans objet : état local.

```text
∀ fam,ep,ls,i. OrionTrustStateUpdated(fam,ep,ls)@i ⇒ n_active(ls) ≤ 1 ∧ n_next(ls) ≤ 1
```

- Portée : un profil, une rotation.
- Trace nominale : Mise à jour qui installe une feuille suivante en gardant l'active.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-03-E04.
- Réfutation : Une mise à jour qui laisse trois feuilles autorisées.
- Mutation : La mise à jour ajoute la feuille suivante sans retirer l'ancienne suivante. Attendu : IDE-03-P15 contredite ; IDE-03-E04 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-03-E01 : Une négociation nominale sous une génération cliente et une feuille gateway uniques.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §3.3, §3.4, §7.1.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,fp,sd,gn,fl,ka,re,s0,c0,tgt0,ts0,req0,gfp,a,to,resp,pr,gn2,act,ca,fam,ep,ls,snap,sn2,i,k,j,l,u,v,w,x,y,z,q,b2. PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ RequestSent(s0,t,m;c0,tgt0,ts0,req0)@u ∧ ChannelAuthenticatedAtOrion(s0,gfp,a)@v ∧ OrionTrustStateRead(pr,pt_response,sn2)@w ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@x ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ GatewayTrustStateRead(s,pt_commit,snap)@l ∧ CommitSigned(p,t,c,gn,m;g)@y ∧ ClientGenerationCommitted(p,gn2,ca)@z ∧ OrionGenerationSwitched(pr,gn2,act)@q ∧ OrionTrustStateUpdated(fam,ep,ls)@b2 ∧ wgkey(pr) = p ∧ j < i ∧ k < i ∧ u < i ∧ w < x ∧ i < l ∧ l < y ∧ z < q
```

- Portée : un profil, une gateway, un pair.
- Trace nominale : 1. PeerAdmitted ; 2. RequestSent ; 3. ChannelAuthenticatedAtOrion et ChannelAuthenticatedAtGateway ; 4. RequestAccepted ; 5. GatewayTrustStateRead au commit ; 6. CommitSigned ; 7. ResponseVerifiedByOrion après OrionTrustStateRead ; ClientGenerationCommitted puis OrionGenerationSwitched ; OrionTrustStateUpdated.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E02 : Un chevauchement : deux acceptations de générations différentes autour de l'activation, puis bascule d'Orion.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §4.1 de ROTATION-CERTIFICATS.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : la clé TLS de chaque génération. Présente : requêtes sous N puis N+1 autour de l'activation.

```text
∃ g,p,s,s2,c,c2,t,t2,m,tgt,tgt2,ts,ts2,req,req2,fp,fp2,sd,sd2,gn,gn2,fl,ka,re,act,ca,pr,i,i2,a,u,z,q,j,k,k2,s0,c0,tgt0,ts0,req0. PeerAdmitted(p,fp,cfp(req),gn,fl,ka,re)@j ∧ ClientGenerationCommitted(p,gn2,ca)@z ∧ ClientGenerationAdmissionActivated(p,gn2,act)@a ∧ ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ChannelAuthenticatedAtGateway(s2,fp2,sd2)@k2 ∧ RequestAccepted(g,p,s2,c2,t2,m;tgt2,ts2,req2)@i2 ∧ OrionGenerationSwitched(pr,gn2,act)@q ∧ RequestSent(s0,t2,m;c0,tgt0,ts0,req0)@u ∧ wgkey(pr) = p ∧ gn ≠ gn2 ∧ z < a ∧ i < a ∧ a < i2 ∧ z < q
```

- Portée : une gateway, un pair, deux générations.
- Trace nominale : 1. PeerAdmitted génération N ; 2. RequestAccepted sous N ; 3. ClientGenerationCommitted puis ClientGenerationAdmissionActivated ; 4. OrionGenerationSwitched ; 5. RequestSent et RequestAccepted sous N+1. Autres événements de l'énoncé : ChannelAuthenticatedAtGateway.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E03 : Une révocation et un retrait tombent entre la requête et le commit ; la confirmation est reçue et aucun commit n'est signé.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-28. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §3.4, §11.2.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : la clé de l'identité révoquée. Présente : la confirmation après la révocation, sur la connexion déjà authentifiée.

```text
∃ g,p,s,c,t,m,tgt,ts,req,fp,sd,e,x,na,l,r,snap,i,j,k,v. ChannelAuthenticatedAtGateway(s,fp,sd)@k ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ TrustRevocationDecided(fp,e,x)@j ∧ TrustGenerationRetired(client,gen_of(cfp(req)),na)@v ∧ ConfirmationReceived(s,t)@r ∧ GatewayTrustStateRead(s,pt_commit,snap)@l ∧ k < i ∧ i < j ∧ j < r ∧ r < l ∧ x ≤ τ(l) ∧ ¬client_trusted(snap,p,fp,cfp(req)) ∧ ¬(∃ y,c9,gn0,m0,g9. CommitSigned(p,t,c9,gn0,m0;g9)@y)
```

- Portée : une gateway, un pair, une révocation entre requête et commit.
- Trace nominale : 1. ChannelAuthenticatedAtGateway ; 2. RequestAccepted ; 3. TrustRevocationDecided (identité du client) ; TrustGenerationRetired ; 4. ConfirmationReceived ; 5. GatewayTrustStateRead au commit ; aucun CommitSigned de cette transaction : le refus du commit ne passe pas par RequestRejected, qui est un refus de requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-03-E04 : Rotation de la feuille gateway : Orion vise une paire, est refusé, vise l'autre, puis l'état est mis à jour.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-07, MEN-08. Lots porteurs : TAM-02, TAM-07, TAM-09, TLA-08.
Contrat : §13 étape 7.
Adversaire : ADV-NET, ADV-C-TLS, ADV-PEER, ADV-TRUST, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-TRUST : l'état de confiance en chevauchement. Présente : sans objet : parcours d'Orion honnête.

```text
∃ s0,s1,t,t2,m,c0,c2,tgt1,tgt2,ts0,ts2,req1,req2,gfp,a,pr,sn,sn2,to,c,g,resp,fam,ep,ls,code,why,na,i,j,k,l,u,v,w,x,y. ChannelAuthenticatedAtOrion(s0,gfp,a)@j ∧ OrionTrustStateRead(pr,pt_request,sn)@k ∧ RequestSent(s0,t,m;c0,tgt1,ts0,req1)@i ∧ RequestRejected(s0,target,code,why)@l ∧ RequestSent(s1,t2,m;c2,tgt2,ts2,req2)@u ∧ OrionTrustStateRead(pr,pt_response,sn2)@v ∧ ResponseVerifiedByOrion(t2,accepted,to;s1,c,g,resp)@w ∧ TrustGenerationRetired(gateway,gleaf(resp),na)@x ∧ OrionTrustStateUpdated(fam,ep,ls)@y ∧ tgt1 ≠ tgt2 ∧ k < i ∧ i < l ∧ l < u ∧ v < w ∧ u < w
```

- Portée : un profil, une gateway en cours de rotation de feuille.
- Trace nominale : 1. ChannelAuthenticatedAtOrion ; 2. OrionTrustStateRead ; 3. RequestSent (feuille visée) ; 4. RequestRejected ; 5. RequestSent (autre feuille) ; 6. OrionTrustStateRead ; 7. ResponseVerifiedByOrion ; TrustGenerationRetired ; OrionTrustStateUpdated.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### IDE-04

#### IDE-04-P01 : Un certificat PQ vérifié porte la version 2.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ version(cert) = 2
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Certificat de version 2 vérifié.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de version 1 ou 3 vérifié.
- Mutation : La vérification retire le test de version. Attendu : IDE-04-P01 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:78`). verify refuse une version différente de PQ_CERTIFICATE_VERSION.

#### IDE-04-P02 : Un certificat PQ vérifié porte le rôle attendu par sa position.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ role(cert) = rl
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Certificat client dans la requête, gateway dans la réponse.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de rôle gateway présenté comme client, ou l'inverse.
- Mutation : La vérification ne compare pas le rôle. Attendu : IDE-04-P02 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:82`). verify compare le rôle à celui attendu.

#### IDE-04-P03 : Un certificat PQ vérifié porte une série de 16 octets non nulle.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ len(serial(cert)) = 16 ∧ serial(cert) ≠ zero16
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Série de 16 octets non nulle.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de série nulle vérifié.
- Mutation : La vérification n'écarte pas la série nulle. Attendu : IDE-04-P03 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:79`). verify refuse une série dont tous les octets sont nuls ; la longueur est fixée par le type.

#### IDE-04-P04 : Un certificat PQ vérifié est signé par une CA-PQ en vigueur, jamais auto-signé pour une leaf gateway.

Natures : Authentification, Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ sig_ok(cert,ca_pq_in_force(i)) ∧ (rl = gateway ⇒ issuer(cert) ≠ subject(cert))
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Signature de la CA-PQ en vigueur ; leaf gateway distincte de son émetteur.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01, IDE-04-E02.
- Réfutation : Un certificat signé par une autre clé, ou une leaf gateway auto-signée, vérifié.
- Mutation : La vérification accepte tout certificat dont la signature se vérifie sous sa propre clé. Attendu : IDE-04-P04 contredite ; IDE-04-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-04-P05 : Un certificat PQ vérifié est lié à l'identité de sa position : clé WireGuard et sujet.

Natures : Authentification, Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ (rl = client ⇒ wgkey(cert) = cwg(req) ∧ fpr(cert) ∈ admitted_pq_fps(p)) ∧ (rl = gateway ⇒ subject(cert) = srvname(prof(s0)) ∧ wgkey(cert) = gwkey(prof(s0)))
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Certificat client lié à la clé de la requête, certificat gateway lié au nom et à la clé du profil.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat lié à une autre clé WireGuard ou à un autre nom, vérifié.
- Mutation : La vérification ne compare pas la clé WireGuard du certificat à celle de la requête. Attendu : IDE-04-P05 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:83`, `crates/aether/src/key_negotiation/messages.rs:84`). verify compare le sujet attendu et la clé WireGuard attendue.

#### IDE-04-P06 : La fenêtre d'un certificat PQ vérifié est bien formée : début avant fin et durée d'au plus 825 jours.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ not_before(cert) ≤ not_after(cert) ∧ not_after(cert) - not_before(cert) ≤ 825 jours
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Fenêtre de moins de 825 jours.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat de 900 jours vérifié.
- Mutation : La vérification ne contrôle pas la durée maximale. Attendu : IDE-04-P06 contredite ; IDE-04-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-04-P07 : Un certificat PQ vérifié est valide à l'instant de la vérification.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ not_before(cert) ≤ wall(i) ∧ wall(i) ≤ not_after(cert)
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Instant dans la fenêtre.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat expiré ou pas encore valide vérifié.
- Mutation : La vérification n'utilise pas l'instant courant. Attendu : IDE-04-P07 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:85`, `crates/aether/src/key_negotiation/messages.rs:86`). verify compare l'instant courant aux deux bornes, inclusives.

#### IDE-04-P08 : La clé ML-DSA d'un certificat PQ vérifié a la longueur et la forme FIPS 204.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §3.4, §4.2.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ len(mldsa_pk(cert)) = 2592 ∧ fips204_pk_ok(mldsa_pk(cert)) ∧ len(wgkey(cert)) = 32
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Clé de 2592 octets de forme valide.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un certificat vérifié avec une clé tronquée ou mal formée.
- Mutation : La vérification ne décode pas la clé du sujet. Attendu : IDE-04-P08 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:97`). verify décode la clé du sujet en longueur exacte puis la construit.

#### IDE-04-P09 : Le certificat PQ n'a qu'une empreinte canonique, SHA-256 des octets signés suivis de la signature préfixée par sa longueur.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : RUST-01.
Contrat : §8.1.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat qu'il construit avec ses propres clés ; ADV-NET : un certificat copié. Présente : dans la requête qu'il signe sur sa propre connexion (gateway), ou dans une réponse copiée (Orion).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,cert,rl,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ cert = cert_of(req) ∧ rl = client) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ cert = gcert_of(resp) ∧ rl = gateway)) ⇒ fpval(cert,i) = fpr(cert) ∧ fpr(cert) = sha256(signed_bytes(cert) ++ u32(len(sig(cert))) ++ sig(cert))
```

- Portée : un certificat PQ client et un certificat PQ gateway.
- Trace nominale : Empreinte comparée égale à l'empreinte canonique.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Une comparaison faite sur une autre représentation (serde_json, texte en majuscules).
- Mutation : La vérification compare l'empreinte de la forme JSON sérialisée. Attendu : IDE-04-P09 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:146`, `crates/aether/src/key_negotiation/messages.rs:153`). fingerprint hache les octets signés puis la signature préfixée de sa longueur ; une seule représentation.

#### IDE-04-P10 : Un certificat PQ client est revérifié à l'instant du commit.

Natures : Fonctions, Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-07. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4, §11.2.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : un certificat dont la fenêtre se termine entre requête et commit. Présente : la confirmation signée avant l'expiration, présentée après.

```text
∀ p,t,c,gen,m,g,s,c1,m1,tgt,ts,req,i,k. CommitSigned(p,t,c,gen,m;g)@i ∧ RequestAccepted(g,p,s,c1,t,m1;tgt,ts,req)@k ⇒ cert_checks_ok(cert_of(req),wall(i))
```

- Portée : une gateway, un certificat qui expire entre requête et commit.
- Trace nominale : Certificat valide à la requête et au commit.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E01.
- Réfutation : Un commit signé après l'expiration ou le retrait de l'ancre du certificat de la requête.
- Mutation : Le commit ne refait pas les vérifications de certificat. Attendu : IDE-04-P10 contredite ; IDE-04-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:688`). Le commit revérifie les certificats sous la confiance courante (client_trust_holds).

#### IDE-04-P11 : Une requête acceptée ne l'est que sous une empreinte PQ admise, quelle que soit la signature de l'émetteur.

Natures : Authentification. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-06. Lots porteurs : TAM-02.
Contrat : §3.3, §3.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS d'un pair admis ; ADV-CA-PQ (profil du registre, hors noyau) : la clé de la CA-PQ pour forger un certificat portant la clé WireGuard du pair avec la clé ML-DSA de l'adversaire. Présente : une requête signée avec la clé ML-DSA de l'adversaire et le certificat forgé, sur la connexion du pair.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ ∃ f,w,gn,fl,ka,re,j. PeerAdmitted(w,f,cfp(req),gn,fl,ka,re)@j ∧ w = p ∧ j < i
```

- Portée : une gateway, un client, une CA-PQ divulguée.
- Trace nominale : Requête portant une empreinte admise pour p.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : IDE-04-E03, IDE-04-E01.
- Réfutation : Une requête acceptée portant une empreinte non admise, présentée avec un certificat forgé sous la clé divulguée de la CA-PQ.
- Mutation : La gateway accepte tout certificat PQ dont la chaîne est valable sous la CA-PQ sans comparer l'empreinte au pair admis. Attendu : IDE-04-P11 contredite par un certificat forgé ; IDE-04-E03 reste atteinte.
- Rust : non_examinée. À établir.

#### IDE-04-E01 : Un certificat PQ client puis un certificat PQ gateway sont vérifiés et le commit est signé.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-10. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET, ADV-C-TLS. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,s0,to,resp,gen,f,gn,fl,ka,re,a,b,d,e. PeerAdmitted(p,f,cfp(req),gn,fl,ka,re)@a ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@b ∧ CommitSigned(p,t,c,gen,m;g)@d ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@e ∧ a < b ∧ b < d
```

- Portée : une gateway, un client.
- Trace nominale : 1. PeerAdmitted ; 2. RequestAccepted ; 3. ResponseVerifiedByOrion ; 4. CommitSigned.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-04-E02 : Une leaf gateway auto-signée est refusée par Orion.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-07. Lots porteurs : TAM-02, RUST-01.
Contrat : §3.4.
Adversaire : ADV-PEER, ADV-NET, ADV-C-TLS. Obtient : ADV-NET : substitue la leaf dans la réponse copiée. Présente : dans la réponse.

```text
∃ t,md,cto,life,to,s0,c,g,resp,a,x. ResponseSigned(t,md,cto,life;g,c,resp)@a ∧ ResponseVerifiedByOrion(t,refused,to;s0,c,g,resp)@x ∧ a < x ∧ issuer(gcert_of(resp)) = subject(gcert_of(resp))
```

- Portée : un profil avec domaine de confiance.
- Trace nominale : 1. ResponseSigned ; 2. ResponseVerifiedByOrion avec résultat refusé pour une leaf auto-signée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### IDE-04-E03 : Un certificat PQ forgé sous une CA-PQ divulguée est présenté sur la connexion d'un pair et refusé faute d'empreinte admise.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-05, MEN-06. Lots porteurs : TAM-02.
Contrat : §3.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS plus ADV-CA-PQ (registre) : la clé de la CA-PQ. Présente : sur la connexion du pair.

```text
∃ s,t,code,why,d,r,l,x,gen0,scope,ph. SecretDisclosed(ca_pq,issuer,gen0,scope,x,ph)@d ∧ RequestReceived(s,t)@r ∧ RequestRejected(s,fingerprint,code,why)@l ∧ d < r ∧ r < l ∧ ¬admitted_fp(cfp_of(s,t))
```

- Portée : une gateway, un client admis, une CA-PQ divulguée.
- Trace nominale : 1. SecretDisclosed (clé de la CA-PQ) ; 2. RequestReceived (certificat forgé) ; 3. RequestRejected au rang fingerprint.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FIL-01

#### FIL-01-P01 : Une trame acceptée tient en 65 536 octets au plus.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ size(w) ≤ 65536
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Trame de 65 536 octets.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée de plus de 65 536 octets.
- Mutation : Le décodeur lit la longueur annoncée sans la plafonner. Attendu : FIL-01-P01 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P02 : Une trame acceptée porte exactement les champs autorisés pour son type et son mode.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ keys(w) = allowed_keys(kind(w),mode_of(w))
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Trame aux champs exacts.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec un champ inconnu ou un champ requis absent.
- Mutation : Le décodeur ignore les champs inconnus. Attendu : FIL-01-P02 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P03 : Chaque chaîne d'une trame acceptée est sous sa représentation canonique.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ canonical_repr(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Trame aux chaînes canoniques.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec un base64 sans remplissage ou un hexadécimal en majuscules.
- Mutation : Le décodeur accepte les deux formes. Attendu : FIL-01-P03 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P04 : Les longueurs décodées d'une trame acceptée sont celles du protocole.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ decoded_len_ok(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Longueurs exactes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec un challenge de 31 octets ou une clé ML-KEM de 1567.
- Mutation : Le décodeur ne contrôle que la longueur du texte. Attendu : FIL-01-P04 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P05 : Les contrôles cryptographiques d'entrée ont réussi avant l'emploi.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ crypto_inputs_ok(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Clé ML-KEM et signature ML-DSA bien formées.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée dont la clé d'encapsulation échoue au contrôle FIPS 203.
- Mutation : Le décodeur saute le contrôle de la clé d'encapsulation. Attendu : FIL-01-P05 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P06 : Une trame acceptée porte la version 5 et un mode connu.

Natures : Fonctions, Audit. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ version(w) = 5 ∧ (has_mode(w) ⇒ mode_of(w) ∈ modes_v5)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Version 5, mode ml_kem.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame de version 4 ou de mode classic acceptée.
- Mutation : Le décodeur accepte les versions précédentes pour un profil migré. Attendu : FIL-01-P06 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P07 : Un identifiant ou un horodatage acceptés ne sont pas nuls.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ nonzero_ids(w)
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Identifiants non nuls.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Une trame acceptée avec une transaction toute à zéro.
- Mutation : Le décodeur accepte l'identifiant nul. Attendu : FIL-01-P07 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P08 : Un nom de serveur accepté est canonique.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : une trame modifiée ; ADV-PEER : une trame qu'il compose avec ses clés. Présente : ADV-PEER : sur sa propre connexion vers la gateway ; côté Orion les trames viennent d'une gateway honnête ou d'une copie (ADV-NET).

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,w,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ w = wire(s,t)) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ w = wire(s0,t)) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ w = wire_confirmation(p,t)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ w = wire_commit(s0,t)) ∨ (ChallengeVerifiedByOrion(s0,c,accepted)@i ∧ w = wire_challenge(s0,c))) ⇒ has_name(w) ⇒ canonical_name(name(w))
```

- Portée : une trame de chacun des cinq types.
- Trace nominale : Nom canonique.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01.
- Réfutation : Un nom accepté avec majuscule ou point final.
- Mutation : Le décodeur normalise le nom au lieu de le refuser. Attendu : FIL-01-P08 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-P09 : Une réservation de slot n'a lieu qu'après tous les contrôles de rang 1 à 11 de la requête.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-05, RUST-01.
Contrat : §13.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-PEER : une requête dont un contrôle échoue. Présente : sur sa propre connexion.

```text
∀ p,t,gb,ga,prev,m,i,s,r. SlotReserved(p,t,gb,ga,prev,m)@i ∧ RequestReceived(s,t)@r ⇒ ∃ j. RequestChecksPassed(s,t,ranks_1_11)@j ∧ r < j ∧ j < i
```

- Portée : une gateway, une requête mal formée puis une requête valide.
- Trace nominale : Réception, tous les contrôles réussis, puis réservation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-01-E01, FIL-01-E02.
- Réfutation : Une réservation de slot sans RequestChecksPassed antérieur sur la même connexion : la gateway réserve avant le contrôle de la cible ou de la signature.
- Mutation : La gateway réserve le slot avant les contrôles de forme. Attendu : FIL-01-P09 contredite ; FIL-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-01-E01 : Une requête valide est reçue, contrôlée, acceptée et réserve le slot ; les quatre autres types de trame sont acceptés.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-29. Lots porteurs : RUST-01, RUST-05.
Contrat : §4.1, §13.
Adversaire : ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,gb,ga,prev,r,j,a,b,d,e,f,i. RequestReceived(s,t)@r ∧ RequestChecksPassed(s,t,ranks_1_11)@j ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ SlotReserved(p,t,gb,ga,prev,m)@i ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@b ∧ ConfirmationAccepted(p,t,c,gen)@d ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@e ∧ ChallengeVerifiedByOrion(s0,c,accepted)@f ∧ f < r ∧ r < j ∧ j < a ∧ a < i ∧ i < b ∧ b < d ∧ d < e
```

- Portée : une gateway, un client.
- Trace nominale : 1. ChallengeVerifiedByOrion ; 2. RequestReceived ; 3. RequestChecksPassed ; 4. RequestAccepted ; 5. SlotReserved ; 6. ResponseVerifiedByOrion ; 7. ConfirmationAccepted ; 8. CommitVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-01-E02 : Une requête mal formée est rejetée au rang form avant toute réservation de slot.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01, RUST-05.
Contrat : §13.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-PEER : sa requête mal formée. Présente : sur sa propre connexion.

```text
∃ s,t,code,why,r,l. RequestReceived(s,t)@r ∧ RequestRejected(s,forms,code,why)@l ∧ r < l ∧ malformed(s,t) ∧ ¬(∃ p,gb,ga,prev,m,k. SlotReserved(p,t,gb,ga,prev,m)@k)
```

- Portée : une gateway, une requête mal formée.
- Trace nominale : 1. RequestReceived ; 2. RequestRejected au rang form ; aucun SlotReserved pour la transaction ; la connexion est fermée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FIL-02

#### FIL-02-P01 : Chaque type d'objet vérifié l'est sous son seul contexte ML-DSA et son seul préfixe de domaine.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,x,k,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ k = k_request ∧ x = req) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ k = k_response ∧ x = resp) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ k = k_confirmation ∧ x = conf(t,c)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ k = k_commit ∧ x = commit(t,c))) ⇒ sigctx(k,x) = dom(k) ∧ sigprefix(k,x) = dom(k)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Chaque objet vérifié sous le domaine de son type.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Un objet vérifié sous le domaine d'un autre type, ou sans préfixe de domaine dans le message.
- Mutation : La vérification de la confirmation emploie le contexte du commit. Attendu : FIL-02-P01 contredite ; FIL-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/mod.rs:57`). Les domaines sont des constantes distinctes par type.

#### FIL-02-P02 : Les octets signés de la confirmation et du commit d'un même couple (transaction, challenge) diffèrent.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-09. Lots porteurs : RUST-01.
Contrat : §8.4.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie la confirmation signée par Orion ; ADV-PEER : sa propre confirmation. Présente : comme commit vers Orion (relais de la connexion hors profil : exigerait les deux clés TLS).

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ sigbytes(k_confirmation,conf(t,c)) ≠ sigbytes(k_commit,commit(t,c))
```

- Portée : une confirmation et un commit pour (t,c).
- Trace nominale : Octets distincts : domaines distincts.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Une confirmation signée dont la signature se vérifie comme commit : domaines égaux ou préfixe commun sans séparateur.
- Mutation : La confirmation et le commit emploient la même chaîne de domaine. Attendu : FIL-02-P02 contredite ; FIL-02-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/authentication.rs:124`). Confirmation et commit ont deux domaines distincts, composés par la même fonction.

#### FIL-02-P03 : La version fait partie des octets signés de chaque type : deux versions donnent deux messages.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,x,k,i. ((RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ k = k_request ∧ x = req) ∨ (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ k = k_response ∧ x = resp) ∨ (ConfirmationAccepted(p,t,c,gen)@i ∧ k = k_confirmation ∧ x = conf(t,c)) ∨ (CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ k = k_commit ∧ x = commit(t,c))) ⇒ ∀ v'. v' ≠ version(x) ⇒ sigbytes(k,with_version(x,v')) ≠ sigbytes(k,x)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Octets dépendant de la version.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux versions d'un même objet dont les octets signés sont égaux.
- Mutation : Le champ de version est retiré des octets signés. Attendu : FIL-02-P03 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P04 : L'encodage signé de la requête est injectif.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.2.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,x,k,i. (RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ k = k_request ∧ x = req) ⇒ ∀ r'. wf_request(r') ∧ r' ≠ x ⇒ sigbytes(k_request,r') ≠ sigbytes(k_request,x)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Deux requêtes distinctes, deux suites d'octets distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux requêtes bien formées distinctes aux mêmes octets : deux serveurs de noms dont la concaténation coïncide, ou un champ optionnel absent confondu avec une valeur vide.
- Mutation : L'encodage retire la longueur du nom de serveur. Attendu : FIL-02-P04 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P05 : L'encodage signé de la réponse est injectif.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.3.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,x,k,i. (ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ k = k_response ∧ x = resp) ⇒ ∀ r'. wf_response(r') ∧ r' ≠ x ⇒ sigbytes(k_response,r') ≠ sigbytes(k_response,x)
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Deux réponses distinctes, deux suites d'octets distinctes.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux réponses bien formées distinctes aux mêmes octets : ciphertext absent confondu avec un ciphertext de longueur nulle, ou délai confondu avec la durée de vie.
- Mutation : L'encodage retire le préfixe d'option du ciphertext. Attendu : FIL-02-P05 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P06 : L'encodage signé du certificat PQ est injectif et son empreinte aussi.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.1.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : copie d'un objet signé ; ADV-PEER : objets qu'il signe avec ses propres clés. Présente : dans un autre type ou une autre version d'objet.

```text
∀ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,x,k,i. (RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ k = k_request ∧ x = req) ⇒ ∀ q'. wf_cert(q') ∧ q' ≠ cert_of(x) ⇒ sigbytes(k_cert,q') ≠ sigbytes(k_cert,cert_of(x)) ∧ fpr(q') ≠ fpr(cert_of(x))
```

- Portée : les quatre types d'objet signés de la négociation (requête, réponse, confirmation, commit).
- Trace nominale : Deux certificats distincts, deux empreintes distinctes (sous HYP-12).
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux certificats distincts aux mêmes octets signés, ou à la même empreinte hors collision.
- Mutation : L'encodage du certificat omet le rôle. Attendu : FIL-02-P06 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-P07 : Aucune chaîne de domaine n'est préfixe d'une autre.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET. Obtient : sans objet : constantes du protocole. Présente : sans objet : constantes du protocole.

```text
∀ p,t,c,gen,i,k,k'. ConfirmationAccepted(p,t,c,gen)@i ∧ k ∈ kinds_v5 ∧ k' ∈ kinds_v5 ∧ k ≠ k' ⇒ ¬prefix(dom(k),dom(k'))
```

- Portée : tous les domaines du §8.
- Trace nominale : Domaines pq-certificate-v2, pq-request-v5, pq-response-v5, pq-confirmation-v5, pq-commit-v5, pq-in-tunnel-release-v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-02-E01.
- Réfutation : Deux types dont un domaine est préfixe de l'autre, par exemple un pq-commit-v5 et un pq-commit-v5-bis.
- Mutation : Un type ajouté dont le domaine étend celui du commit. Attendu : FIL-02-P07 contredite ; FIL-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-02-E01 : Les quatre types d'objet sont vérifiés dans une négociation nominale.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-10, MEN-04. Lots porteurs : RUST-01.
Contrat : §8.
Adversaire : ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,c,t,m,tgt,ts,req,to,s0,resp,gen,a,b,d,e. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@b ∧ ConfirmationAccepted(p,t,c,gen)@d ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@e ∧ a < b ∧ b < d ∧ d < e
```

- Portée : une gateway, un client.
- Trace nominale : 1. RequestAccepted ; 2. ResponseVerifiedByOrion ; 3. ConfirmationAccepted ; 4. CommitVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### FIL-03

#### FIL-03-P01 : Orion n'accepte aucune réponse dont le délai de confirmation sort de [1, 45] secondes, signée ou non.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, TIM-02, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer un délai interdit ; ADV-GW-ALT : une gateway dont le comportement diffère. Présente : une réponse correctement signée sur la connexion d'une gateway qu'il termine seulement avec la clé TLS (hors profil) ou, pour ADV-GW-ALT, honnêtement.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ 1 ≤ to ∧ to ≤ 45
```

- Portée : un profil, une gateway signant un délai de 0 ou 46.
- Trace nominale : Délai de 30 secondes accepté.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E02.
- Réfutation : Une réponse acceptée avec un délai de 0, de 46 ou de 4 294 967 295 secondes : Orion borne la valeur au lieu de la refuser, ou ne la contrôle pas.
- Mutation : Orion borne le délai à 45 secondes au lieu de refuser. Attendu : FIL-03-P01 contredite ; FIL-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/aether/src/key_negotiation/messages.rs:632`). La validation de la réponse refuse un délai hors bornes.

#### FIL-03-P02 : Orion n'accepte que la durée de PSK du mode : 86 400 s en ml_kem, 0 en static_psk.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une durée incompatible ; ADV-GW-ALT : une gateway dont le comportement diffère. Présente : une réponse correctement signée.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ (selmode(resp) = ml_kem ⇒ life(resp) = 86400) ∧ (selmode(resp) = static_psk ⇒ life(resp) = 0)
```

- Portée : un profil, deux modes.
- Trace nominale : Réponse ml_kem de durée 86 400.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E03.
- Réfutation : Une réponse acceptée de mode ml_kem avec une durée de 0, ou de mode static_psk avec une durée de 86 400.
- Mutation : Orion accepte toute durée non nulle. Attendu : FIL-03-P02 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P03 : Orion n'accepte que le mode qu'il a demandé.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer un mode plus faible ; ADV-GW-ALT : une gateway qui répond en static_psk. Présente : une réponse correctement signée.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ selmode(resp) = m
```

- Portée : un profil, une réponse d'un autre mode.
- Trace nominale : Mode demandé égal au mode de la réponse.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E03.
- Réfutation : Une réponse acceptée d'un mode plus faible que celui demandé.
- Mutation : Orion accepte le mode sélectionné par la gateway. Attendu : FIL-03-P03 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P04 : Une requête acceptée par la gateway ne porte que les champs de son mode.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.1.
Adversaire : ADV-PEER, ADV-NET. Obtient : ADV-PEER : sa propre requête aux deux matériaux. Présente : sur sa propre connexion.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ⇒ (m = ml_kem ⇒ has(req,kem_pk) ∧ ¬has(req,psk_commitment)) ∧ (m = static_psk ⇒ has(req,psk_commitment) ∧ ¬has(req,kem_pk))
```

- Portée : une gateway, deux modes.
- Trace nominale : Requête ml_kem avec sa clé KEM seule.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01.
- Réfutation : Une requête acceptée portant les deux matériaux, ou celui d'un autre mode.
- Mutation : La gateway ignore le champ qui ne correspond pas au mode. Attendu : FIL-03-P04 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P05 : Une réponse acceptée par Orion ne porte le ciphertext qu'en ml_kem.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse au champ en trop. Présente : une réponse correctement signée.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ (selmode(resp) = ml_kem ⇒ has(resp,kem_ct)) ∧ (selmode(resp) = static_psk ⇒ ¬has(resp,kem_ct))
```

- Portée : un profil, deux modes.
- Trace nominale : Réponse ml_kem avec son ciphertext.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E03.
- Réfutation : Une réponse static_psk acceptée avec un ciphertext, ou une réponse ml_kem sans ciphertext.
- Mutation : Orion ignore le ciphertext en static_psk. Attendu : FIL-03-P05 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-P06 : Une réponse refusée ne laisse aucune pose : pas d'installation sans réponse acceptée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11, MEN-10. Lots porteurs : TLA-04, TIM-02.
Contrat : §13 étape 8.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une valeur interdite. Présente : une réponse correctement signée.

```text
∀ t,cid,i. OrionInstallCallIssued(t,cid)@i ⇒ ∃ to,s0,c,g,resp,j. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@j ∧ j < i
```

- Portée : un profil, une réponse refusée puis une réponse acceptée.
- Trace nominale : Réponse acceptée puis installation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : FIL-03-E01, FIL-03-E02.
- Réfutation : Un appel d'installation pour une transaction dont la réponse a été refusée : Orion installe avant la validation du délai.
- Mutation : Orion pose le candidat puis valide la réponse. Attendu : FIL-03-P06 contredite ; FIL-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### FIL-03-E01 : Une réponse nominale (mode ml_kem ou static_psk, délai de 30 secondes) est acceptée puis installée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11. Lots porteurs : TLA-04, TIM-02, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT, ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ s0,t,c0,tgt0,ts0,req0,g,p,s,c,tgt,ts,req,to,resp,cid,m,a,b,d,e. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@a ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@b ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@d ∧ OrionInstallCallIssued(t,cid)@e ∧ to = 30 ∧ a < b ∧ b < d ∧ d < e
```

- Portée : un profil, une gateway.
- Trace nominale : 1. RequestSent ; 2. RequestAccepted ; 3. ResponseVerifiedByOrion avec un délai de 30 secondes ; 4. OrionInstallCallIssued.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-03-E02 : Une réponse correctement signée avec un délai interdit est refusée sans installation.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11. Lots porteurs : TLA-04, TIM-02, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT, ADV-NET, ADV-PEER. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway ; ADV-GW-ALT : une gateway qui signe un délai de 46. Présente : une réponse correctement signée.

```text
∃ t,md,cto,life,g,c,resp,to,s0,a,b,cid,k. ResponseSigned(t,md,cto,life;g,c,resp)@a ∧ ResponseVerifiedByOrion(t,refused,to;s0,c,g,resp)@b ∧ (to < 1 ∨ to > 45) ∧ a < b ∧ ¬(∃ k2,cid2. OrionInstallCallIssued(t,cid2)@k2)
```

- Portée : un profil, une gateway signant un délai de 46.
- Trace nominale : 1. ResponseSigned avec un délai de 46 ; 2. ResponseVerifiedByOrion refusée ; aucun OrionInstallCallIssued.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### FIL-03-E03 : Une réponse correctement signée d'un mode ou d'une durée incompatibles est refusée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-11. Lots porteurs : TLA-04, RUST-02.
Contrat : §7.2.
Adversaire : ADV-G-MLDSA, ADV-GW-ALT, ADV-NET, ADV-PEER. Obtient : ADV-G-MLDSA : la clé ML-DSA de la gateway ; ADV-GW-ALT : une gateway qui répond en static_psk. Présente : une réponse correctement signée.

```text
∃ s0,t,m,c0,tgt0,ts0,req0,md,cto,life,g,c,resp,to,a,b,d. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@a ∧ ResponseSigned(t,md,cto,life;g,c,resp)@b ∧ ResponseVerifiedByOrion(t,refused,to;s0,c,g,resp)@d ∧ a < b ∧ b < d ∧ (md ≠ m ∨ life ≠ expected_life(m))
```

- Portée : un profil, une gateway.
- Trace nominale : 1. RequestSent ; 2. ResponseSigned d'un autre mode ou d'une autre durée ; 3. ResponseVerifiedByOrion refusée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### AUT-01

#### AUT-01-P01 : La gateway n'accepte une requête que pour la transaction et le mode qu'Orion a envoyés.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : RequestSent(t,m) puis RequestAccepted(t,m).
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation (t,m) d'un client honnête sans RequestSent(t,m) antérieur.
- Mutation : La signature de la requête n'engage plus le mode. Attendu : AUT-01-P01 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P02 : Le challenge de la requête acceptée est celui qu'Orion a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ chal(req) = c0 ∧ c = c0
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Challenge de la connexion signé par Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont le challenge diffère de celui qu'Orion a reçu et signé.
- Mutation : La signature n'engage plus server_challenge. Attendu : AUT-01-P02 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P03 : Le matériel de clé de la requête acceptée est celui qu'Orion a émis.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ keymat(req) = keymat(req0)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Clé KEM ou engagement émis par Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont la clé KEM est remplacée par celle de l'adversaire.
- Mutation : La signature n'engage plus kem_public_key. Attendu : AUT-01-P03 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P04 : La clé WireGuard du client de la requête acceptée est celle qu'Orion a émise.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ cwg(req) = cwg(req0)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Clé du client intacte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont la clé WireGuard du client diffère de celle d'Orion.
- Mutation : La signature n'engage plus client_wg_public_key. Attendu : AUT-01-P04 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P05 : La gateway attendue (clé WireGuard, nom, empreinte PQ) de la requête acceptée est celle qu'Orion a visée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ tgt = tgt0
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : tgt égal à la cible d'Orion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont la cible diffère de celle d'Orion : clé WireGuard de la gateway, nom ou empreinte PQ remplacés.
- Mutation : La signature n'engage plus gateway_wg_public_key, server_name et gateway_certificate_fingerprint. Attendu : AUT-01-P05 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P06 : Le certificat PQ du client de la requête acceptée est celui qu'Orion a visé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ cfp(req) = cfp(req0)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Empreinte du certificat client intacte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation sous une autre empreinte de certificat client que celle d'Orion.
- Mutation : La signature n'engage plus l'empreinte du certificat client. Attendu : AUT-01-P06 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P07 : L'horodatage de la requête acceptée est celui qu'Orion a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ ts = ts0
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Horodatage intact.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation dont l'horodatage diffère de celui d'Orion.
- Mutation : La signature n'engage plus timestamp_unix. Attendu : AUT-01-P07 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P08 : Chaque requête envoyée par Orion est acceptée au plus une fois.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-09. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8.2.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée d'Orion présentée deux fois ; une session d'un client honnête exige les deux clés TLS. Présente : sur deux connexions de la gateway.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,g,p,s,c,tgt,ts,req,g2,p2,s2,c2,m2,tgt2,ts2,req2,i,k,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ RequestAccepted(g2,p2,s2,c2,t,m2;tgt2,ts2,req2)@k ⇒ i = k
```

- Portée : une gateway, un client honnête, deux gateways.
- Trace nominale : Un RequestSent, un RequestAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Deux acceptations de la même requête d'Orion : sur deux connexions, deux gateways ou deux redémarrages.
- Mutation : La gateway ne consomme pas le challenge et accepte la même requête deux fois. Attendu : AUT-01-P08 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P09 : La gateway qui accepte est celle qu'Orion a choisie.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §13 étape 4 rang 4.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS : une connexion ouverte avec la clé TLS du client, sans signature ; relais ADV-C-TLS cumulé à ADV-G-TLS : la requête signée par Orion sur le challenge relayé (une session d'un client honnête exige les deux clés TLS) ; ADV-G-MLDSA : aucune requête d'Orion. Présente : une requête signée par Orion, ou modifiée par l'adversaire, sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ⇒ ∃ s0,c0,tgt0,ts0,req0,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ j < i ∧ tgt0 = ident(g)
```

- Portée : une gateway, un client honnête, un adversaire réseau.
- Trace nominale : Orion vise g, g accepte.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une acceptation par une gateway autre que celle visée par Orion : relais vers une autre gateway sous la même CA, pair malveillant, rotation (§13 étape 7).
- Mutation : MUT-02 Attendu : AUT-01-P09 contredite ; FRA-02-P04 contredite, y compris sous ADV-PEER et sous une rotation sans adversaire, non sous le seul relais ; AUT-01-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/heliosd/src/key_negotiation/protocol.rs:65`). La gateway compare la cible à son identité servie avant toute consultation de la table des pairs.

#### AUT-01-P10 : Orion n'accepte une réponse que si la gateway du profil l'a signée pour sa transaction et son challenge.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ g = gw(prof(s0))
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : ResponseSigned puis ResponseVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01, AUT-01-E02.
- Réfutation : Une réponse acceptée sans ResponseSigned de la gateway du profil pour (t,c).
- Mutation : Orion n'authentifie plus le signataire de la réponse. Attendu : AUT-01-P10 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P11 : Le mode accepté par Orion est celui que la gateway a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ md = selmode(resp)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Mode signé égal au mode accepté.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée dont le mode diffère du mode signé.
- Mutation : La signature de la réponse n'engage plus selected_mode. Attendu : AUT-01-P11 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P12 : Les deux identités WireGuard de la réponse acceptée sont celles qui ont été signées.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ cwg(resp) = cwg(resp2) ∧ gwg(resp) = gwg(resp2)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Identités signées égales aux identités acceptées.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée dont une clé WireGuard diffère de celle qui a été signée.
- Mutation : La signature de la réponse n'engage plus les clés WireGuard. Attendu : AUT-01-P12 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P13 : Le ciphertext de la réponse acceptée est celui que la gateway a signé.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ kct(resp) = kct(resp2)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Ciphertext signé égal au ciphertext accepté.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée avec un ciphertext remplacé par celui de l'adversaire.
- Mutation : La signature de la réponse n'engage plus kem_ciphertext. Attendu : AUT-01-P13 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P14 : Les délais de la réponse acceptée sont ceux que la gateway a signés.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §8.3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ∃ md,cto,life,resp2,j. ResponseSigned(t,md,cto,life;g,c,resp2)@j ∧ j < i ∧ cto = to ∧ life = life(resp)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Délais signés égaux aux délais acceptés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée dont le délai ou la durée diffère de ce qui a été signé.
- Mutation : La signature de la réponse n'engage plus les deux délais. Attendu : AUT-01-P14 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P15 : Le challenge de la réponse acceptée est celui de la requête d'Orion.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ chal(resp) = c0
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Challenge de la réponse égal à celui de la requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée pour (t) portant un autre challenge.
- Mutation : Orion ne compare pas le challenge de la réponse. Attendu : AUT-01-P15 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P16 : Les clés WireGuard de la réponse acceptée sont celles de la requête d'Orion.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ cwg(resp) = cwg(req0) ∧ gwg(resp) = gwg(req0)
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Clés de la réponse égales à celles de la requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Une réponse acceptée liée à une autre clé WireGuard de la gateway.
- Mutation : Orion ne compare pas la clé de la gateway de la réponse à celle du profil. Attendu : AUT-01-P16 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P17 : La gateway qui a signé la réponse acceptée est celle qu'Orion a visée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2, §13 étape 3.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ s0,t,m,c0,tgt0,ts0,req0,to,c,g,resp,i,j. RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ⇒ ident(g) = tgt0
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : g égale à la gateway visée.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01, AUT-01-E02.
- Réfutation : Une réponse acceptée signée par une autre gateway que celle visée (même CA).
- Mutation : Orion ne vérifie pas l'identité de la gateway signataire. Attendu : AUT-01-P17 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P18 : Chaque requête d'Orion est suivie d'au plus une réponse acceptée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion ; ADV-G-MLDSA : la clé ML-DSA de la gateway pour signer une réponse. Présente : ADV-G-TLS : une réponse forgée sur la connexion qu'il termine ; ADV-G-MLDSA : une réponse signée sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,t2,to2,s1,c2,g2,resp2,i,k. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ ResponseVerifiedByOrion(t,accepted,to2;s1,c2,g2,resp2)@k ⇒ i = k
```

- Portée : un profil Orion, la gateway du profil, un adversaire qui termine la connexion.
- Trace nominale : Une réponse acceptée par transaction.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Deux réponses acceptées pour la même transaction : une réponse rejouée.
- Mutation : Orion garde sa transaction ouverte après la première réponse. Attendu : AUT-01-P18 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P19 : Une requête d'un client honnête acceptée sur une autre connexion que celle d'Orion est exactement la requête d'Orion, pour la gateway visée.

Natures : Accord injectif. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08. Lots porteurs : TAM-03, TAM-04.
Contrat : §7.1, §8, §17.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : relais : la clé TLS de la gateway lui fait terminer la connexion d'Orion et la clé TLS du client lui ouvre une connexion vers la gateway (les deux clés sont nécessaires : avec une seule, il n'obtient ni le challenge de la gateway ni la signature de la réponse). Présente : la requête signée par Orion, inchangée, sur la connexion qu'il a ouverte.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i,s0,c0,tgt0,ts0,req0,j. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ honnete(p) ∧ RequestSent(s0,t,m;c0,tgt0,ts0,req0)@j ∧ s ≠ s0 ⇒ req = req0 ∧ tgt0 = ident(g)
```

- Portée : une gateway, un client honnête, un relais qui termine la connexion d'Orion et ouvre une connexion vers la gateway.
- Trace nominale : Relais : acceptation sur s de la requête envoyée sur s0.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E02.
- Réfutation : Un relais qui obtient l'acceptation d'une requête différente de celle d'Orion, ou d'une gateway différente de celle visée.
- Mutation : La requête signée n'engage plus la gateway attendue ni le challenge. Attendu : AUT-01-P19 contredite ; AUT-01-E02 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P20 : Les octets signés de la requête dépendent de chacun des champs que le contrat dit engagés.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-10. Lots porteurs : RUST-01.
Contrat : §8.2.
Adversaire : ADV-NET, ADV-PEER. Obtient : ADV-NET : modifie un champ ; ADV-PEER : requête qu'il signe. Présente : sur la connexion de la gateway.

```text
∀ g,p,s,c,t,m,tgt,ts,req,i,f,x. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ f ∈ f_req ∧ x ≠ field(req,f) ⇒ sigbytes(k_request,set_field(req,f,x)) ≠ sigbytes(k_request,req)
```

- Portée : une gateway ; f_req = (version, server_challenge, transaction_id, mode, client_wg_public_key, gateway_wg_public_key, server_name, gateway_certificate_fingerprint, client_nonce, timestamp_unix, kem_public_key ou static_psk_commitment, certificate_fingerprint du client).
- Trace nominale : Chaque champ de f_req modifie les octets signés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Un champ de f_req dont la modification laisse les octets signés inchangés : champ omis de l'encodage.
- Mutation : L'encodage de la requête omet un champ de f_req. Attendu : AUT-01-P20 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-P21 : Les octets signés de la réponse dépendent de chacun des champs que le contrat dit engagés.

Natures : Fonctions. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : RUST-01.
Contrat : §8.3.
Adversaire : ADV-NET, ADV-G-MLDSA. Obtient : ADV-NET : modifie un champ ; ADV-G-MLDSA : réponse qu'il signe. Présente : sur une connexion qu'il ne peut pas terminer sans la clé TLS.

```text
∀ t,to,s0,c,g,resp,i,f,x. ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@i ∧ f ∈ f_resp ∧ x ≠ field(resp,f) ⇒ sigbytes(k_response,set_field(resp,f,x)) ≠ sigbytes(k_response,resp)
```

- Portée : un profil ; f_resp = (version, transaction_id, server_challenge, selected_mode, gateway_wg_public_key, client_wg_public_key, gateway_nonce, kem_ciphertext optionnel, confirmation_timeout_secs, psk_lifetime_secs, certificate_fingerprint de la gateway).
- Trace nominale : Chaque champ de f_resp modifie les octets signés.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-01-E01.
- Réfutation : Un champ de f_resp dont la modification laisse les octets signés inchangés : par exemple le ciphertext ou la durée de vie.
- Mutation : L'encodage de la réponse omet la durée de vie du PSK. Attendu : AUT-01-P21 contredite ; AUT-01-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-01-E01 : Un accord nominal : requête d'Orion, acceptation, réponse signée, réponse acceptée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08, MEN-11. Lots porteurs : TAM-03, TAM-04, RUST-01.
Contrat : §7.1, §7.2.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,s0,c,t,m,tgt,ts,req,md,cto,life,resp,to,a,b,d,e. RequestSent(s0,t,m;c,tgt,ts,req)@a ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@b ∧ ResponseSigned(t,md,cto,life;g,c,resp)@d ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@e ∧ s = s0 ∧ tgt = ident(g) ∧ a < b ∧ b < d ∧ d < e ∧ honnete(p)
```

- Portée : une gateway, un client honnête.
- Trace nominale : 1. RequestSent ; 2. RequestAccepted ; 3. ResponseSigned ; 4. ResponseVerifiedByOrion, sur la même connexion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-01-E02 : Relais (RPL-09) : la requête d'Orion est acceptée sur la connexion du relais avec un accord complet, sur une autre connexion que celle d'Orion.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-08. Lots porteurs : TAM-03, TAM-04, RUST-01.
Contrat : §7.1, §17.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-C-TLS plus ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion d'Orion, la clé TLS du client pour ouvrir la connexion vers la gateway. Présente : la requête signée par Orion, inchangée, sur la connexion du relais.

```text
∃ g,p,s,s0,c,b,t,m,tgt,ts,req,md,cto,life,resp,to,a,x,i,j,k,l. ChallengeIssued(g,s,c,b,p)@a ∧ RequestSent(s0,t,m;c,tgt,ts,req)@j ∧ AdversaryMessageInjected(quic,request,s0)@x ∧ RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@i ∧ ResponseSigned(t,md,cto,life;g,c,resp)@k ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@l ∧ s ≠ s0 ∧ tgt = ident(g) ∧ honnete(p) ∧ a < j ∧ j < x ∧ x < i ∧ i < k ∧ k < l
```

- Portée : une gateway, un client honnête, un relais.
- Trace nominale : 1. ChallengeIssued sur s (relayé à Orion) ; 2. RequestSent sur s0 ; 3. AdversaryMessageInjected (origine s0) ; 4. RequestAccepted sur s ; 5. ResponseSigned ; 6. ResponseVerifiedByOrion sur s0. Les deux clés TLS sont nécessaires.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### AUT-02

#### AUT-02-P01 : Une confirmation acceptée d'un client honnête a été envoyée par Orion pour la même transaction et le même challenge.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §11.2 étape 2.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : ADV-C-TLS : la clé TLS du client pour ouvrir une connexion ; ADV-G-TLS cumulé à ADV-C-TLS : la confirmation d'une session honnête. Présente : sur la connexion du client.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ∧ honnete(p) ⇒ ∃ j. ConfirmationSent(t,c)@j ∧ j < i
```

- Portée : une gateway, un client honnête.
- Trace nominale : ConfirmationSent puis ConfirmationAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation acceptée pour (t,c) sans ConfirmationSent antérieur : l'adversaire avec la clé TLS du client la fabrique.
- Mutation : La gateway accepte la confirmation sans vérifier la signature. Attendu : AUT-02-P01 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P02 : Une confirmation envoyée par Orion n'est acceptée qu'une fois.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §11.2.
Adversaire : ADV-C-TLS, ADV-G-TLS. Obtient : ADV-C-TLS : la clé TLS du client pour ouvrir une connexion ; ADV-G-TLS cumulé à ADV-C-TLS : la confirmation d'une session honnête. Présente : sur deux connexions.

```text
∀ t,c,j,p,gen,p2,gen2,i,k. ConfirmationSent(t,c)@j ∧ ConfirmationAccepted(p,t,c,gen)@i ∧ ConfirmationAccepted(p2,t,c,gen2)@k ⇒ i = k
```

- Portée : une gateway, un client honnête.
- Trace nominale : Un envoi, une acceptation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Deux acceptations de la même confirmation.
- Mutation : La gateway ne retire pas la transaction `preparing` à l'acceptation. Attendu : AUT-02-P02 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P03 : La confirmation acceptée est signée par la clé PQ du certificat lié à la requête.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §8.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; la clé PQ d'une autre génération du pair. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,g,s,c1,m,tgt,ts,req,i,k. ConfirmationAccepted(p,t,c,gen)@i ∧ RequestAccepted(g,p,s,c1,t,m;tgt,ts,req)@k ⇒ verifier_key(conf(t,c)) = pqkey(cert_of(req))
```

- Portée : une gateway, un pair à deux générations.
- Trace nominale : Clé de vérification égale à celle du certificat de la requête.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation vérifiée sous une autre clé du même pair (autre génération).
- Mutation : La gateway vérifie la confirmation sous n'importe quelle clé admise pour le pair. Attendu : AUT-02-P03 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P04 : La confirmation acceptée est vérifiée sous le domaine de la confirmation.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §8.4.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une signature d'un autre type par le même signataire. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ sigctx(k_confirmation,conf(t,c)) = dom_confirmation
```

- Portée : une gateway.
- Trace nominale : Contexte pq-confirmation-v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation acceptée sous un autre contexte, par exemple celui du commit.
- Mutation : La gateway vérifie la confirmation sous le contexte du commit. Attendu : AUT-02-P04 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P05 : Une confirmation acceptée suit la requête acceptée et la réponse signée de la même transaction.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §11.2.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; un identifiant de transaction. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ ∃ g,s,m,tgt,ts,req,md,cto,life,resp,a,b. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ ResponseSigned(t,md,cto,life;g,c,resp)@b ∧ a < b ∧ b < i
```

- Portée : une gateway, un client.
- Trace nominale : RequestAccepted, ResponseSigned, ConfirmationAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Une confirmation acceptée sans requête acceptée ni réponse signée de la même transaction.
- Mutation : La gateway accepte une confirmation pour une transaction qui n'a pas reçu de réponse. Attendu : AUT-02-P05 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P06 : Une confirmation acceptée porte la génération courante du slot.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étape 1.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une confirmation ancienne. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,i. ConfirmationAccepted(p,t,c,gen)@i ⇒ ∃ gb,prev,m,j. SlotReserved(p,t,gb,gen,prev,m)@j ∧ j < i ∧ ¬(∃ t2,gb2,ga2,prev2,m2,k. SlotReserved(p,t2,gb2,ga2,prev2,m2)@k ∧ j < k ∧ k < i ∧ t2 ≠ t)
```

- Portée : une gateway, deux transactions successives du même pair.
- Trace nominale : SlotReserved puis ConfirmationAccepted sans autre réservation.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01, AUT-02-E02.
- Réfutation : Une confirmation acceptée après qu'une autre transaction a pris le slot du pair.
- Mutation : La gateway compare la génération seulement au premier verrou (D-04). Attendu : AUT-02-P06 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P07 : Un commit signé implique une confirmation acceptée de la même transaction et du même challenge.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étapes 2 à 5.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une transaction sans confirmation. Présente : sur la connexion du pair.

```text
∀ p,t,c,gen,m,g,i. CommitSigned(p,t,c,gen,m;g)@i ⇒ ∃ j. ConfirmationAccepted(p,t,c,gen)@j ∧ j < i
```

- Portée : une gateway, un client.
- Trace nominale : ConfirmationAccepted puis CommitSigned.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit signé sans confirmation acceptée : la gateway signe le commit à la réception de la requête.
- Mutation : La gateway signe le commit avant d'accepter la confirmation. Attendu : AUT-02-P07 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P08 : Un commit vérifié par Orion a été signé par la gateway pour la même transaction et le même challenge.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4, §8.4.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS de la gateway pour terminer la connexion ; ADV-G-MLDSA : la clé ML-DSA pour signer. Présente : un commit forgé ou signé sur une connexion qu'il ne termine pas.

```text
∀ t,s0,c,g,i. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ⇒ ∃ p,gen,m,j. CommitSigned(p,t,c,gen,m;g)@j ∧ j < i
```

- Portée : un profil, une gateway.
- Trace nominale : CommitSigned puis CommitVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit accepté par Orion sans CommitSigned de la gateway pour (t,c).
- Mutation : Orion n'authentifie pas la signature du commit. Attendu : AUT-02-P08 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P09 : Un commit signé n'est vérifié qu'une fois par Orion.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS : la clé TLS ; ADV-G-MLDSA : un commit signé obtenu. Présente : le même commit présenté deux fois (ADV-G-MLDSA : sur une connexion qu'il ne termine pas : exige ADV-G-TLS cumulé).

```text
∀ t,s0,c,g,s1,i,k. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ CommitVerifiedByOrion(t,accepted;s1,c,g)@k ⇒ i = k
```

- Portée : un profil, une gateway.
- Trace nominale : Une vérification.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Deux vérifications du même commit.
- Mutation : Orion ne ferme pas la transaction après la première vérification. Attendu : AUT-02-P09 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P10 : Le commit vérifié par Orion l'est sous la clé de la leaf gateway employée.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-08. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4, §13 étape 7.
Adversaire : ADV-G-MLDSA, ADV-G-TLS. Obtient : ADV-G-MLDSA : la clé d'une autre leaf autorisée. Présente : un commit signé par cette leaf.

```text
∀ t,s0,c,g,to,resp,i,k. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@k ⇒ verifier_key(commit(t,c)) = pqkey_of_leaf(gleaf(resp))
```

- Portée : un profil, deux leafs gateway.
- Trace nominale : Clé du commit égale à celle de la leaf de la réponse.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit vérifié sous une autre leaf autorisée que celle de la réponse.
- Mutation : Orion vérifie le commit sous la clé PQ du profil, sans retenir la leaf de la réponse. Attendu : AUT-02-P10 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P11 : Le commit vérifié par Orion l'est sous le domaine du commit.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-10. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.4, §8.4.
Adversaire : ADV-G-MLDSA, ADV-G-TLS. Obtient : ADV-G-MLDSA : une signature d'un autre type par la même clé. Présente : présentée comme commit.

```text
∀ t,s0,c,g,i. CommitVerifiedByOrion(t,accepted;s0,c,g)@i ⇒ sigctx(k_commit,commit(t,c)) = dom_commit
```

- Portée : un profil.
- Trace nominale : Contexte pq-commit-v5.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01.
- Réfutation : Un commit accepté sous un autre contexte.
- Mutation : Orion vérifie le commit sous le contexte de la confirmation. Attendu : AUT-02-P11 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-P12 : Un commit n'est signé que pour la génération courante du slot, jamais révoquée ni supplantée.

Natures : Authentification, Accord. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étapes 1 et 5.
Adversaire : ADV-C-TLS. Obtient : ADV-C-TLS : la clé TLS ; une confirmation ancienne. Présente : après la révocation.

```text
∀ p,t,c,gen,m,g,i. CommitSigned(p,t,c,gen,m;g)@i ⇒ ∃ gb,prev,j. SlotReserved(p,t,gb,gen,prev,m)@j ∧ j < i ∧ ¬(∃ t2,gb2,ga2,prev2,m2,k. SlotReserved(p,t2,gb2,ga2,prev2,m2)@k ∧ j < k ∧ k < i ∧ t2 ≠ t) ∧ ¬(∃ x1,x2,x3,k2. SlotRevoked(p,x1,x2,x3)@k2 ∧ j < k2 ∧ k2 < i)
```

- Portée : une gateway, une révocation de slot entre confirmation et commit.
- Trace nominale : SlotReserved puis CommitSigned sans autre événement de slot.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-02-E01, AUT-02-E02.
- Réfutation : Un commit signé après qu'une révocation de slot ou une autre réservation a changé la génération.
- Mutation : La gateway signe le commit sans revérifier la génération sous le verrou. Attendu : AUT-02-P12 contredite ; AUT-02-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-02-E01 : Confirmation et commit nominaux, de la requête à la déclaration de fin.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §7.3, §7.4.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-NET, ADV-PEER. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ g,p,s,s0,c,t,m,tgt,ts,req,md,cto,life,resp,to,gb,ga,prev,gen,a,b,d,e,f,h,k,l. RequestAccepted(g,p,s,c,t,m;tgt,ts,req)@a ∧ SlotReserved(p,t,gb,gen,prev,m)@b ∧ ResponseSigned(t,md,cto,life;g,c,resp)@d ∧ ResponseVerifiedByOrion(t,accepted,to;s0,c,g,resp)@e ∧ ConfirmationSent(t,c)@f ∧ ConfirmationAccepted(p,t,c,gen)@h ∧ CommitSigned(p,t,c,gen,m;g)@k ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@l ∧ a < b ∧ b < d ∧ d < e ∧ e < f ∧ f < h ∧ h < k ∧ k < l ∧ honnete(p)
```

- Portée : une gateway, un client honnête.
- Trace nominale : 1. RequestAccepted ; 2. SlotReserved ; 3. ResponseSigned ; 4. ResponseVerifiedByOrion ; 5. ConfirmationSent ; 6. ConfirmationAccepted ; 7. CommitSigned ; 8. CommitVerifiedByOrion.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-02-E02 : Une autre transaction prend le slot du pair avant la confirmation : la confirmation tardive est reçue et non acceptée.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-09, MEN-15. Lots porteurs : TAM-04, TAM-07.
Contrat : §11.2 étape 1.
Adversaire : ADV-C-TLS, ADV-G-TLS, ADV-G-MLDSA, ADV-NET, ADV-PEER. Obtient : ADV-C-TLS : la confirmation d'une session passée. Présente : sur la connexion du pair.

```text
∃ p,t,t2,gb,ga,prev,gb2,ga2,prev2,m,m2,s,a,b,d. SlotReserved(p,t,gb,ga,prev,m)@a ∧ SlotReserved(p,t2,gb2,ga2,prev2,m2)@b ∧ ConfirmationReceived(s,t)@d ∧ a < b ∧ b < d ∧ t ≠ t2 ∧ ¬(∃ c,gen,k. ConfirmationAccepted(p,t,c,gen)@k)
```

- Portée : une gateway, deux transactions.
- Trace nominale : 1. SlotReserved (t) ; 2. SlotReserved (t2) ; 3. ConfirmationReceived pour t ; aucune acceptation. Autres événements de l'énoncé : ConfirmationAccepted.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

### AUT-03

#### AUT-03-P01 : Orion n'envoie la confirmation qu'après avoir évalué favorablement la preuve de handshake.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §7.3, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,c,i. ConfirmationSent(t,c)@i ⇒ ∃ j. OrionHandshakeProofEvaluated(t,accepted)@j ∧ j < i
```

- Portée : un profil, une gateway.
- Trace nominale : Preuve acceptée puis confirmation.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une confirmation envoyée sans preuve acceptée antérieure : Orion confirme dès la pose.
- Mutation : Orion envoie la confirmation à l'installation, sans attendre le handshake. Attendu : AUT-03-P01 contredite ; AUT-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/backend/negotiation.rs:601`). Orion attend la preuve du handshake puis appelle confirm.

#### AUT-03-P02 : L'évaluation favorable de la preuve suit l'installation complète du candidat.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. OrionHandshakeProofEvaluated(t,accepted)@i ⇒ ∃ cid,a,b. OrionInstallCallIssued(t,cid)@a ∧ OrionProfileInstalled(t,cid,false)@b ∧ a < b ∧ b < i
```

- Portée : un profil, une installation partielle.
- Trace nominale : Appel, installation complète, preuve.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une preuve acceptée après une installation partielle ou sans appel d'installation.
- Mutation : Orion évalue la preuve sans attendre le retour d'installation. Attendu : AUT-03-P02 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P03 : La référence de handshake est établie à la pose, jamais inconnue pour une preuve acceptée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2 (D-56).
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. OrionHandshakeProofEvaluated(t,accepted)@i ⇒ ∃ cid,k,v,b,r. OrionProfileInstalled(t,cid,false)@b ∧ OrionPoseReferenceTaken(t,k,v)@r ∧ b < r ∧ r < i ∧ k ≠ unknown
```

- Portée : un profil, un pair recréé puis un pair conservé.
- Trace nominale : Installation, référence prise, preuve.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une preuve acceptée dont la référence a été prise avant la pose ou n'est pas connue.
- Mutation : Orion prend la référence avant l'installation. Attendu : AUT-03-P03 contredite ; AUT-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/backend/negotiation.rs:625`). La référence est prise après la pose puis le handshake attendu est attendu.

#### AUT-03-P04 : Le handshake lu par Orion est strictement plus récent que la référence de pose.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,k,rv,hv,ri,i,r,h. OrionHandshakeProofEvaluated(t,accepted)@i ∧ OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ⇒ r < h ∧ h < i ∧ newer(hv,rv,k)
```

- Portée : un profil, un handshake ancien.
- Trace nominale : Lecture plus récente que la référence.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une preuve acceptée sur un handshake antérieur ou égal à la référence : Orion accepte tout handshake non nul.
- Mutation : Orion accepte l'existence d'un handshake sans comparaison à la référence. Attendu : AUT-03-P04 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P05 : Une référence inconnue fait échouer la preuve.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.2 (D-56).
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,v,i,r. OrionPoseReferenceTaken(t,unknown,v)@r ∧ OrionHandshakeProofEvaluated(t,accepted)@i ⇒ ⊥
```

- Portée : un profil, une référence illisible.
- Trace nominale : Aucune trace : la référence inconnue refuse.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E03.
- Réfutation : Une preuve acceptée après une référence inconnue : Orion traite l'inconnu comme « jamais ».
- Mutation : Orion remplace la référence inconnue par « aucun handshake ». Attendu : AUT-03-P05 contredite ; AUT-03-E01 reste atteinte.
- Rust : examinée à `f9555c87` (`crates/orion-core/src/backend/negotiation.rs:683`). Une référence inconnue est refusée dans l'attente du handshake.

#### AUT-03-P06 : Orion ne déclare la négociation terminée qu'après la vérification du commit.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §7.4.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i. OrionDeclaredUp(t)@i ⇒ ∃ s0,c,g,j. CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i
```

- Portée : un profil, un commit non vérifié.
- Trace nominale : Commit vérifié puis fin déclarée.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une fin déclarée sans commit vérifié : Orion déclare Up à l'envoi de la confirmation.
- Mutation : Orion déclare la fin à l'envoi de la confirmation. Attendu : AUT-03-P06 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P07 : Un commit non reçu avant l'expiration de l'attente d'Orion ne produit aucune fin déclarée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.5, §4.5 (D-47).
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i,s0,c,g,j,k. TimerExpired(commit_wait,orion,t)@i ∧ ¬(CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ⇒ ¬OrionDeclaredUp(t)@k
```

- Portée : un profil, un commit perdu.
- Trace nominale : Attente expirée, aucune fin déclarée.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E02.
- Réfutation : Une fin déclarée après l'expiration de l'attente du commit sans vérification : Orion déclare Up à l'expiration.
- Mutation : Orion déclare la fin à l'expiration de l'attente du commit. Attendu : AUT-03-P07 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P08 : L'attente expirée du commit est enregistrée comme tentative échouée.

Natures : État. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : TLA-04.
Contrat : §11.5.
Adversaire : ADV-G-TLS, ADV-G-MLDSA. Obtient : ADV-G-TLS ou ADV-G-MLDSA : un adversaire sur la gateway ne contrôle pas l'ordre local d'Orion. Présente : sans objet : ordre local d'Orion.

```text
∀ t,i,s0,c,g,j,pr,n,cause,psk,f. TimerExpired(commit_wait,orion,t)@i ∧ ¬(CommitVerifiedByOrion(t,accepted;s0,c,g)@j ∧ j < i) ⇒ ∃ pr,n,cause,psk,f. NegotiationAttemptFailed(pr,n,cause,psk)@f ∧ i < f
```

- Portée : un profil, un commit perdu.
- Trace nominale : Attente expirée puis échec de tentative.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Atteignabilité : AUT-03-E02.
- Réfutation : Une attente expirée sans échec enregistré : Orion reste bloqué en attente.
- Mutation : Orion n'arme pas l'expiration de l'attente du commit. Attendu : AUT-03-P08 contredite ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-P09 : La lecture du handshake par le backend n'est jamais antérieure à la référence prise à la pose.

Natures : Cible. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15, MEN-08. Lots porteurs : EXP-01, EXP-02, TLA-04.
Contrat : §11.2, §13 étape 8.
Adversaire : ADV-FAULT. Obtient : ADV-FAULT : panne ou comportement du backend. Présente : sans objet : lecture du backend.

```text
∀ t,k,rv,hv,ri,r,h. OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ∧ r < h ⇒ backend_monotone(hv,rv,k)
```

- Portée : les backends Linux et Windows, un pair recréé puis un pair conservé.
- Trace nominale : Lecture jamais antérieure à la référence.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-09 (un handshake WireGuard réussi utilise les clés et le PSK effectivement sélectionnés ; n'est utilisée par aucun énoncé d'ordre d'AUT-03).
- Atteignabilité : AUT-03-E01.
- Réfutation : Une lecture après référence plus ancienne que la référence : le backend remet à zéro le dernier handshake au recréement du pair.
- Mutation : Le backend renvoie 0 pour un pair recréé puis un horodatage plus ancien. Attendu : AUT-03-P09 contredite sur la cible ; AUT-03-E01 reste atteinte.
- Rust : non_examinée. À établir.

#### AUT-03-E01 : Un ordre nominal côté Orion : pose, référence, handshake, preuve, confirmation, vérification du commit, fin.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15. Lots porteurs : TLA-04, EXP-01, EXP-02.
Contrat : §7.3, §7.4, §13 étape 8.
Adversaire : ADV-G-TLS, ADV-G-MLDSA, ADV-FAULT. Obtient : aucun objet adverse : trace nominale. Présente : aucun.

```text
∃ t,cid,k,rv,hv,ri,c,s0,g,a,b,r,h,e,f,l,u. OrionInstallCallIssued(t,cid)@a ∧ OrionProfileInstalled(t,cid,false)@b ∧ OrionPoseReferenceTaken(t,k,rv)@r ∧ HandshakeReadByOrion(t,hv,ri)@h ∧ OrionHandshakeProofEvaluated(t,accepted)@e ∧ ConfirmationSent(t,c)@f ∧ CommitVerifiedByOrion(t,accepted;s0,c,g)@l ∧ OrionDeclaredUp(t)@u ∧ a < b ∧ b < r ∧ r < h ∧ h < e ∧ e < f ∧ f < l ∧ l < u ∧ k ≠ unknown ∧ newer(hv,rv,k)
```

- Portée : un profil, une gateway.
- Trace nominale : 1. OrionInstallCallIssued ; 2. OrionProfileInstalled ; 3. OrionPoseReferenceTaken ; 4. HandshakeReadByOrion ; 5. OrionHandshakeProofEvaluated ; 6. ConfirmationSent ; 7. CommitVerifiedByOrion ; 8. OrionDeclaredUp.
- Hypothèses : HYP-18 (le backend expose les observations (lecture du dernier handshake), acquittements et échecs selon le contrat d'interface) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-03-E02 : Le commit est perdu : l'attente d'Orion expire et la tentative échoue.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15. Lots porteurs : TLA-04.
Contrat : §11.5.
Adversaire : ADV-G-TLS, ADV-G-MLDSA, ADV-FAULT. Obtient : ADV-FAULT : le commit est perdu. Présente : sans objet.

```text
∃ t,c,f,e,pr,n,cause,psk,x. ConfirmationSent(t,c)@f ∧ TimerExpired(commit_wait,orion,t)@e ∧ NegotiationAttemptFailed(pr,n,cause,psk)@x ∧ f < e ∧ e < x ∧ ¬(∃ s0,g,l. CommitVerifiedByOrion(t,accepted;s0,c,g)@l) ∧ ¬(∃ u. OrionDeclaredUp(t)@u)
```

- Portée : un profil, une gateway, un commit perdu.
- Trace nominale : Suite de AUT-03-E01 jusqu'à ConfirmationSent (preuve acceptée comprise, AUT-03-P01), puis 1. ConfirmationSent ; 2. TimerExpired (attente du commit) ; 3. NegotiationAttemptFailed ; aucune vérification, aucune fin. Autres événements de l'énoncé : CommitVerifiedByOrion, OrionDeclaredUp.
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.

#### AUT-03-E03 : Une référence inconnue fait échouer la preuve.

Natures : Atteignabilité. Modes : ml_kem, static_psk (static_psk : NV-01, NV-02, population possiblement vide). Menaces : MEN-15. Lots porteurs : TLA-04.
Contrat : §11.2.
Adversaire : ADV-G-TLS, ADV-G-MLDSA, ADV-FAULT. Obtient : ADV-FAULT : le backend refuse la lecture. Présente : sans objet.

```text
∃ t,v,r,e. OrionPoseReferenceTaken(t,unknown,v)@r ∧ OrionHandshakeProofEvaluated(t,refused)@e ∧ r < e
```

- Portée : un profil, un backend dont la lecture échoue.
- Trace nominale : 1. OrionPoseReferenceTaken (référence inconnue) ; 2. OrionHandshakeProofEvaluated (refusée).
- Hypothèses : HYP-01 (canal QUIC/mTLS honnête : livraison authentifiée liée à la connexion tant que les clés TLS tiennent ; n'accorde pas l'injection de données authentifiées sur un canal honnête) ; HYP-07 (adversaire actif : profils du noyau cités par la fiche, avec la manière dont il obtient et présente l'objet).
- Rust : non_examinée. Sans objet : atteignabilité du modèle.
<!-- END:proprietes -->

## Rejeux

Aucun cas de rejeu n'est déclaré dans ce lot. Les deux cas que PROP-FRA lui transmet, RPL-09 et RPL-18, reçoivent leur réponse dans la table
des transmissions reçues (section Frontières et transmissions).

<!-- BEGIN:rejeux -->
| Cas | Message | D'où | Vers où | Phase | Cache | Redémarrage | Divulgation | Profils | Obtient | Présente | Exclu par | Événement attendu | Menaces | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
<!-- END:rejeux -->

<!-- BEGIN:profils -->

<!-- END:profils -->

## Compromissions

Pour chaque fiche, les profils d'`adversary.yaml` (noyau et registre) sous lesquels l'énoncé reste revendiqué, et ceux sous lesquels il ne
l'est pas, avec la raison. Les natures Authentification, Accord et Accord injectif nomment les sept divulgations du catalogue : clé TLS du
client seule, ML-DSA seule, WireGuard seule, TLS plus ML-DSA, mélange de générations, gateway TLS seule, gateway ML-DSA seule.

<!-- BEGIN:compromis -->
| Fiche | Revendiqué sous | Non revendiqué sous |
| --- | --- | --- |
| IDE-01-P01 | ADV-NET (la configuration ne dépend d'aucune clé ; un attaquant réseau ne la change pas) | aucun |
| IDE-01-P02 | ADV-NET (la configuration ne dépend d'aucune clé) | aucun |
| IDE-01-P03 | ADV-NET (la configuration ne dépend d'aucune clé) | aucun |
| IDE-01-P04 | ADV-NET (la configuration ne dépend d'aucune clé) | aucun |
| IDE-01-P05 | ADV-C-TLS (l'adversaire détient la clé TLS : la chaîne est valable ; la fiche ne conclut rien sur la requête (IDE-02-P09)); ADV-C-MLDSA (avec la seule clé ML-DSA du client, aucune chaîne TLS n'est valable : l'énoncé tient); ADV-C-WG (la clé WireGuard n'ouvre aucune connexion QUIC : l'énoncé tient); ADV-G-TLS (la clé TLS de la gateway n'intervient pas dans la vérification du client); ADV-G-MLDSA (la clé de signature de la gateway n'intervient pas dans la vérification du client) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-01-P06 | ADV-C-TLS (la clé TLS d'une identité révoquée ne rouvre pas de canal : revendiqué); ADV-C-MLDSA (aucun effet sur la chaîne TLS); ADV-C-WG (aucun effet sur la chaîne TLS); ADV-G-TLS (n'intervient pas); ADV-G-MLDSA (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-01-P07 | ADV-G-TLS (avec la seule clé TLS de la gateway, le nom du profil reste celui de la feuille : revendiqué); ADV-G-MLDSA (n'intervient pas sur le nom); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-01-P08 | ADV-G-TLS (l'ancienne clé TLS ne suffit pas : l'état l'écarte); ADV-G-MLDSA (n'intervient pas); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-01-P09 | ADV-G-TLS (la clé de la feuille révoquée ne suffit pas); ADV-G-MLDSA (n'intervient pas); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-01-P10 | ADV-G-TLS (une autre feuille de la même CA n'est pas l'épinglage : revendiqué); ADV-G-MLDSA (n'intervient pas); ADV-C-TLS (n'intervient pas); ADV-C-MLDSA (n'intervient pas); ADV-C-WG (n'intervient pas) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-01-P11 | ADV-G-TLS (sans la clé ML-DSA, le commit n'est pas signé : revendiqué); ADV-G-MLDSA (sans la clé TLS, la connexion d'Orion n'est pas terminée : revendiqué); ADV-C-TLS (sans effet sur la gateway servie); ADV-C-MLDSA (sans effet); ADV-C-WG (sans effet) | ADV-C-TLS-MLDSA (sans effet sur l'identité de la gateway); ADV-C-GEN-MIX (sans effet sur l'identité de la gateway); ADV-G-TLS-MLDSA (les deux couches de la gateway sont divulguées : usurpation hors du périmètre revendiqué (catalogue, ligne gateway TLS ou ML-DSA seule)) |
| IDE-01-P12 | ADV-G-MLDSA (sans la clé TLS la connexion n'est pas terminée : revendiqué); ADV-C-TLS (sans effet); ADV-C-MLDSA (sans effet); ADV-C-WG (sans effet) | ADV-C-TLS-MLDSA (sans effet sur le canal côté Orion); ADV-C-GEN-MIX (sans effet sur le canal côté Orion); ADV-G-TLS (avec la clé TLS de la gateway, l'adversaire termine le canal : l'énoncé est faux par construction ; la protection est portée par IDE-01-P11) |
| IDE-01-P13 | ADV-C-MLDSA (sans clé TLS, aucun canal : revendiqué); ADV-C-WG (sans clé TLS, aucun canal : revendiqué); ADV-G-TLS (sans effet sur le client); ADV-G-MLDSA (sans effet) | ADV-C-TLS (avec la clé TLS du client l'adversaire ouvre un canal sans démarrage d'Orion : l'énoncé est faux ; la protection est portée par IDE-02-P09 (commit) et AUT-02-P01); ADV-C-TLS-MLDSA (avec les deux clés, un canal s'ouvre : même renvoi); ADV-C-GEN-MIX (même renvoi) |
| IDE-02-P01 | ADV-C-TLS (un certificat non admis n'obtient pas de challenge : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-02-P02 | ADV-PEER (un pair admis ne prend pas l'empreinte d'un autre : revendiqué) | aucun |
| IDE-02-P03 | ADV-PEER (un pair admis ne prend pas la leaf PQ d'un autre : revendiqué) | aucun |
| IDE-02-P04 | ADV-PEER (revendiqué) | aucun |
| IDE-02-P05 | ADV-PEER (revendiqué) | aucun |
| IDE-02-P06 | ADV-FAULT (revendiqué : un refus est atomique) | aucun |
| IDE-02-P07 | ADV-C-TLS (l'identité TLS détermine le pair : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-PEER (revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-02-P08 | ADV-C-TLS (la clé TLS seule ne signe aucune requête : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-PEER (un pair admis ne déclare pas la clé d'un autre : revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-02-P09 | ADV-C-TLS (la clé TLS seule n'obtient aucun commit (confirmation signée exigée : AUT-02-P01) : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (la clé WireGuard seule n'ouvre pas de connexion : revendiqué); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-PEER (un pair admis ne se fait pas signer un commit pour un autre pair : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du pair un commit est signable pour ce pair seulement ; la preuve par handshake est portée par ETAT-03); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P01 | ADV-C-TLS (la clé TLS d'une génération avec la leaf PQ d'une autre est refusée : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (la clé d'une mauvaise génération ne prouve jamais pour la génération choisie : revendiqué); ADV-C-TLS-WG (sans clé ML-DSA aucune requête valable); ADV-C-MLDSA-WG (sans clé TLS du client aucune connexion) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P02 | ADV-C-TLS (la clé TLS d'une génération retirée n'ouvre plus de négociation : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (une clé retirée ne prouve pas pour la génération choisie) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P03 | ADV-C-TLS (la clé TLS d'une identité révoquée ne mène pas à une acceptation : revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P04 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P05 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (revendiqué : la génération est relue au commit) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P06 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-C-GEN-MIX (revendiqué) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P07 | ADV-C-TLS (revendiqué); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P08 | ADV-C-GEN-MIX (revendiqué : la bascule n'utilise pas une génération non engagée) | ADV-C-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-WG (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P09 | ADV-C-GEN-MIX (revendiqué : la propriété est locale à Orion); ADV-C-TLS (sans effet sur cet énoncé) | ADV-C-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-WG (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P10 | ADV-G-MLDSA (une feuille hors état est refusée : revendiqué); ADV-G-TLS (sans clé ML-DSA aucune réponse signée); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé); ADV-CA-PQ (avec la clé de la CA-PQ divulguée, une feuille forgée n'est pas dans l'état : revendiqué tant que l'adversaire ne pilote pas la mise à jour de l'état (profil du registre, hors noyau)) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P11 | ADV-G-TLS (sans clé ML-DSA aucune réponse signée); ADV-G-MLDSA (revendiqué); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P12 | ADV-G-TLS (la paire retirée n'est plus autorisée : revendiqué); ADV-G-MLDSA (revendiqué); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P13 | ADV-C-GEN-MIX (revendiqué : le choix est local à Orion) | ADV-C-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-WG (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-TLS (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-G-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P14 | ADV-G-TLS (revendiqué); ADV-G-MLDSA (revendiqué); ADV-C-TLS (sans effet sur cet énoncé); ADV-C-MLDSA (sans effet sur cet énoncé); ADV-C-WG (sans effet sur cet énoncé) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| IDE-03-P15 | ADV-TRUST (revendiqué) | aucun |
| IDE-04-P01 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P02 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P03 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P04 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P05 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P06 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P07 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P08 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P09 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P10 | ADV-C-TLS (revendiqué : la clé TLS n'est pas lue par la vérification de certificat); ADV-C-MLDSA (revendiqué : la clé ML-DSA du client ne change pas la vérification du certificat); ADV-C-WG (sans effet sur cet énoncé); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (revendiqué : la vérification du certificat ne dépend pas de la clé de signature de la gateway, qui signe la réponse) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (ouvert : adversary.yaml laisse ce profil ouvert pour IDE-04 ; l'appariement des générations est porté par IDE-03-P01) |
| IDE-04-P11 | ADV-C-TLS (revendiqué : la clé TLS seule ne forge pas de certificat PQ admis); ADV-C-MLDSA (sans clé TLS du client aucune connexion); ADV-C-WG (sans clé TLS du client aucune connexion); ADV-G-TLS (sans effet sur cet énoncé); ADV-G-MLDSA (sans effet sur cet énoncé); ADV-CA-PQ (revendiqué par comparaison à l'empreinte admise (profil du registre, sortie du noyau déclarée par exit_rule) : la clé de la CA-PQ ne suffit pas pour une requête acceptée); ADV-ISSUER-PQ (même raisonnement pour l'émetteur délégué (profil du registre)) | ADV-C-TLS-MLDSA (avec la clé ML-DSA du pair, la requête est celle du pair : l'empreinte est admise); ADV-C-GEN-MIX (ouvert : voir IDE-03-P01) |
| FIL-01-P01 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P02 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P03 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P04 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P05 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P06 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P07 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P08 | ADV-NET (fonction de décodage : l'adversaire ne change que la trame); ADV-PEER (idem) | aucun |
| FIL-01-P09 | ADV-NET (revendiqué); ADV-PEER (revendiqué) | aucun |
| FIL-02-P01 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P02 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P03 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P04 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P05 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P06 | ADV-C-TLS (fonction d'encodage : l'adversaire ne change que l'objet); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| FIL-02-P07 | ADV-NET (propriété sur des constantes : aucune capacité adverse n'y entre) | aucun |
| FIL-03-P01 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P02 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P03 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P04 | ADV-PEER (revendiqué); ADV-NET (revendiqué) | aucun |
| FIL-03-P05 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| FIL-03-P06 | ADV-G-MLDSA (la réponse est correctement signée avec une valeur interdite : revendiqué (même dans une réponse signée)); ADV-GW-ALT (revendiqué : une gateway différente n'ajoute pas de valeur permise); ADV-NET (revendiqué) | ADV-PEER (ouvert (adversary.yaml) : un pair n'est pas la gateway d'Orion) |
| AUT-01-P01 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P02 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P03 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P04 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P05 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P06 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P07 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P08 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P09 | ADV-C-TLS (avec la seule clé TLS du client l'adversaire ouvre une connexion mais ne signe pas de requête : revendiqué); ADV-C-MLDSA (avec la seule clé ML-DSA il signe mais n'ouvre pas de connexion : revendiqué); ADV-C-WG (la clé WireGuard ne signe rien : revendiqué); ADV-G-TLS (la clé TLS de la gateway ne signe aucune requête d'Orion : revendiqué ; l'obtention d'une requête d'un client honnête exige en plus ADV-C-TLS (relais, AUT-01-P19)); ADV-G-MLDSA (la clé de signature de la gateway ne signe aucune requête d'Orion : revendiqué) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici) |
| AUT-01-P10 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P11 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P12 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P13 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P14 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P15 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P16 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P17 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P18 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-01-P19 | ADV-C-TLS (seul : pas de relais (il ne termine pas la connexion d'Orion) ; cumulé à ADV-G-TLS : revendiqué); ADV-G-TLS (seul : pas de relais ; cumulé à ADV-C-TLS : revendiqué); ADV-C-MLDSA (sans effet); ADV-C-WG (sans effet); ADV-G-MLDSA (sans effet) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une requête sans événement d'Orion : l'accord est faux et honnete(p) cesse d'être vrai ; adversary.yaml ne revendique pas ce profil pour AUT-01); ADV-C-GEN-MIX (renvoi à IDE-03-P02 et P06 : une clé de génération retirée n'est pas admise ; non revendiqué ici); ADV-C-TLS+ADV-G-TLS (profil composé absent de adversary.yaml : cumul des deux clés TLS ; déclaré ici comme profil manquant, non ajouté au noyau (règle de sortie)) |
| AUT-01-P20 | ADV-C-TLS (fonction d'encodage : indépendante des clés); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| AUT-01-P21 | ADV-C-TLS (fonction d'encodage : indépendante des clés); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-G-TLS (idem); ADV-G-MLDSA (idem) | ADV-C-TLS-MLDSA (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)); ADV-C-GEN-MIX (non revendiqué par cette fiche : la divulgation sort du cas que l'énoncé examine ; la revendication correspondante est portée par la fiche nommée dans la table des compromissions du .md, ou reste ouverte (lecture la plus défavorable)) |
| AUT-02-P01 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P02 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P03 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P04 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P05 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P06 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | ADV-C-TLS-MLDSA (avec la clé TLS et la clé ML-DSA du client, l'adversaire signe une confirmation sans événement d'Orion : l'énoncé est faux ; seule la preuve par handshake (ETAT-03) interdit le commit sans la clé WireGuard ; adversary.yaml laisse ce profil ouvert pour AUT-02) |
| AUT-02-P07 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-MLDSA (revendiqué : l'énoncé ne dépend que de la logique de la gateway); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | aucun |
| AUT-02-P08 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-02-P09 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-02-P10 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-02-P11 | ADV-C-TLS (les clés du client ne signent pas la réponse de la gateway : revendiqué); ADV-C-MLDSA (idem); ADV-C-WG (idem); ADV-C-TLS-MLDSA (idem : revendiqué (adversary.yaml laisse ce profil ouvert pour AUT-02, non pour la réponse)); ADV-C-GEN-MIX (idem); ADV-G-TLS (avec la seule clé TLS de la gateway l'adversaire termine la connexion d'Orion mais ne signe pas la réponse : revendiqué (sans la clé du client, pas de relais vers la vraie gateway)); ADV-G-MLDSA (avec la seule clé ML-DSA l'adversaire signe mais ne termine pas la connexion d'Orion : revendiqué) | ADV-G-TLS-MLDSA (les deux couches de la gateway divulguées : usurpation hors du périmètre revendiqué (catalogue)) |
| AUT-02-P12 | ADV-C-TLS (revendiqué : la clé TLS seule n'obtient pas de confirmation acceptée sans signature d'Orion); ADV-C-MLDSA (revendiqué : la clé ML-DSA seule n'ouvre pas la connexion); ADV-C-WG (revendiqué : la clé WireGuard ne signe rien); ADV-C-GEN-MIX (revendiqué : la clé d'une autre génération ne prouve pas pour la génération choisie (IDE-03-P01)); ADV-G-TLS (revendiqué : n'intervient pas); ADV-G-MLDSA (revendiqué : n'intervient pas); ADV-C-TLS-MLDSA (revendiqué : l'énoncé ne dépend que de la logique de la gateway); ADV-C-TLS-WG (revendiqué : sans clé ML-DSA aucune confirmation); ADV-C-MLDSA-WG (revendiqué : sans clé TLS aucune connexion) | aucun |
| AUT-03-P01 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P02 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P03 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P04 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P05 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P06 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P07 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P08 | ADV-G-TLS (revendiqué : l'ordre est local à Orion); ADV-G-MLDSA (revendiqué : l'ordre est local à Orion); ADV-C-TLS-MLDSA (revendiqué : l'ordre est local à Orion ; le contenu du handshake relève d'ETAT-03) | ADV-FAULT (ouvert (adversary.yaml) : une panne du backend change la lecture); ADV-IMP-04 (ouvert (adversary.yaml) : IMP-04 static_psk sans clé WireGuard); ADV-PEER (ouvert (adversary.yaml)) |
| AUT-03-P09 | ADV-FAULT (ouvert (adversary.yaml) : aucune mesure de la cible n'existe ; composant Cible ouvert sans mesure) | aucun |
<!-- END:compromis -->

## static_psk

<!-- BEGIN:static -->
| Fiche | Modes | static_psk |
| --- | --- | --- |
| IDE-01-P01 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P02 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P03 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P04 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P05 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P06 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P07 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P08 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P09 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P10 | ml_kem, static_psk | Énonçable en static_psk (le canal ne dépend pas du mode) ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| IDE-01-P11 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P12 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-01-P13 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P01 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P02 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P03 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P04 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P05 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P06 | ml_kem, static_psk | Énonçable en static_psk (l'état ne dépend pas du mode) ; NV-01, NV-02 : la population peut être vide. |
| IDE-02-P07 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P08 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-02-P09 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P01 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P02 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P03 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P04 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P05 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P06 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P07 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P08 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P09 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P10 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P11 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P12 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P13 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P14 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-03-P15 | ml_kem, static_psk | Énonçable en static_psk (l'état de confiance ne dépend pas du mode) ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| IDE-04-P01 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P02 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P03 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P04 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P05 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P06 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P07 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P08 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P09 | ml_kem, static_psk | Énonçable en static_psk : le certificat PQ ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| IDE-04-P10 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| IDE-04-P11 | ml_kem, static_psk | Énonçable en static_psk : l'énoncé ne dépend pas du mode ; NV-01 et NV-02 conditionnent la population, qui peut être vide. |
| FIL-01-P01 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P02 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P03 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P04 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P05 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P06 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P07 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P08 | ml_kem, static_psk | Énonçable en static_psk : le décodage ne dépend pas du mode sauf pour les champs propres au mode (FIL-03). |
| FIL-01-P09 | ml_kem, static_psk | Énonçable en static_psk : l'ordre des contrôles ne dépend pas du mode. |
| FIL-02-P01 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P02 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P03 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P04 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P05 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P06 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-02-P07 | ml_kem, static_psk | Énonçable en static_psk : l'encodage ne dépend pas du mode sauf pour les champs optionnels ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P01 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P02 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P03 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P04 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P05 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| FIL-03-P06 | ml_kem, static_psk | Énonçable en static_psk : la durée de PSK vaut 0 dans ce mode et les champs de mode sont ceux du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P01 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P02 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P03 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P04 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P05 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P06 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P07 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P08 | ml_kem, static_psk | Énonçable en static_psk ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P09 | ml_kem, static_psk | Énonçable en static_psk : l'accord ne dépend pas du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P10 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P11 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P12 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P13 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P14 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P15 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P16 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P17 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P18 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : un profil Helios en static_psk côté Orion ; population possiblement vide. |
| AUT-01-P19 | ml_kem, static_psk | Énonçable en static_psk ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P20 | ml_kem, static_psk | Énonçable en static_psk : f_req contient le matériel du mode ; NV-01, NV-02 : population possiblement vide. |
| AUT-01-P21 | ml_kem, static_psk | Énonçable en static_psk : f_resp contient les champs du mode ; NV-02 : population possiblement vide. |
| AUT-02-P01 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P02 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P03 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P04 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P05 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P06 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P07 | ml_kem, static_psk | Énonçable en static_psk (confirmation et commit sont les mêmes) ; NV-01, NV-02 : population possiblement vide. |
| AUT-02-P08 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P09 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P10 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P11 | ml_kem, static_psk | Énonçable en static_psk ; NV-02 : population possiblement vide. |
| AUT-02-P12 | ml_kem, static_psk | Énonçable en static_psk ; NV-01, NV-02 : population possiblement vide. |
| AUT-03-P01 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P02 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P03 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P04 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P05 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P06 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P07 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P08 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
| AUT-03-P09 | ml_kem, static_psk | Énonçable en static_psk : l'ordre côté Orion ne dépend pas du mode ; NV-02 : un profil Helios en static_psk côté Orion, probablement inatteignable par l'import ; population possiblement vide. |
<!-- END:static -->

## Réexamens

D-12, D-42, D-55, D-55-contrat, D-47 et D-56 : ce que chacun change dans la lecture de l'entrée et la fiche qui porte la règle nouvelle.

<!-- BEGIN:reexamens -->
| Entrée | Objet | Lecture avant | Lecture retenue | Propriétés |
| --- | --- | --- | --- | --- |
| D-12 | Confiance du client relue au commit (IMP-17, IFC-02.c3) | IMP-17 et IFC-02.c3 lues comme un instantané unique des empreintes de confiance, sans relecture entre la requête et le commit. | La gateway relit la confiance du client avant le plancher et la signature du commit (§11.2 étape 4) : IFC-02.c3 se lit avec cette relecture ; le contrat est plus fort que l'instantané. Règle nouvelle portée par IDE-03-P05 (relecture sur un instantané du point pt_commit), P06 et P07 (retrait et révocation), IDE-04-P10 (certificat). | IDE-03-P05, IDE-03-P06, IDE-03-P07, IDE-04-P10 |
| D-42 | Paire TLS/PQ ciblée par Orion, état lu une fois par connexion | IMP-17 : l'instant de lecture de l'état de confiance d'Orion pendant une transaction n'est pas précisé. | §13 étape 7 : la feuille PQ de la réponse est la visée, appariée à la feuille TLS de la connexion dans une paire autorisée à l'instant de la vérification. Le code lit un instantané à la connexion : écart, énoncé par IDE-03-P12 (lecture au point pt_response) et IDE-03-P13 (visée), non corrigé. | IDE-03-P10, IDE-03-P11, IDE-03-P12, IDE-03-P13 |
| D-55 | Racines TLS prises de l'état de confiance | L'épinglage d'Orion lu comme celui de l'enrôlement avec repli possible. | Avec un état de confiance, les racines TLS viennent de cet état (feuille active, suivante dès activation) et jamais du certificat d'enrôlement ; un état révoqué ou illisible refuse (§3.3). Énoncé par IDE-01-P08 et P09. | IDE-01-P08, IDE-01-P09, IDE-03-P12 |
| D-55-contrat | Profil sans état de confiance | Non distingué du profil avec état de confiance. | Un profil sans bloc d'état (antérieur au §19) se vérifie contre son seul épinglage d'enrôlement et ne peut pas pivoter : énoncé tel quel par IDE-01-P10 (population possiblement vide en static_psk, NV-02) ; la rotation ne le touche pas. | IDE-01-P10 |
| D-47 | AMB-89 : les deux attentes du commit | Le tableau du §4.5 n'avait pas de ligne pour l'attente du commit par Orion : délai paramètre libre. | Le §4.5 nomme l'attente d'Orion (5 s, vers §11.5) et le délai informatif laissé au client par la gateway : AUT-03-P07 et P08 énoncent que l'expiration de l'attente d'Orion sans commit vérifié ne déclare jamais la fin et enregistre l'échec de la tentative ; la valeur de 5 s est une borne nommée, non énoncée ici (TIM) ; la perte du commit laisse le même PSK (§11.5). | AUT-03-P06, AUT-03-P07, AUT-03-P08 |
| D-56 | Référence de handshake établie à la pose (§11.2) | AMB-05 : même observation des deux côtés, référence d'Orion non spécifiée. | La référence d'Orion est établie à la pose (« jamais » pour un pair recréé, sinon lue juste après la pose) ; une référence inconnue fait échouer la preuve. Touche AUT-03 : AUT-03-P03 (référence à la pose, jamais inconnue), P04 (strictement plus récent), P05 (inconnue refuse) ; la preuve de contenu reste ETAT-03. | AUT-03-P03, AUT-03-P04, AUT-03-P05 |
<!-- END:reexamens -->

## Frontières et transmissions

<!-- BEGIN:frontieres -->
| Identifiant | Reçu de PROP-FRA | Réponse | Propriétés |
| --- | --- | --- | --- |
| H-01 | AUT-01 : la gateway désignée (tgt) par la requête acceptée est celle qu'Orion a choisie ; FRA-02-P04 ne porte que la comparaison locale. | AUT-01-P05 (tgt de la requête acceptée égal à la cible d'Orion) et AUT-01-P09 (la gateway qui accepte est celle qu'Orion a visée) ; côté Orion AUT-01-P17. Direction : la gateway conclut sur Orion honnête ; Orion conclut sur la gateway signataire. MUT-02 contredit AUT-01-P09 et FRA-02-P04. | AUT-01-P05, AUT-01-P09, AUT-01-P17 |
| H-02 | AUT-01, AUT-02 : liaison au canal ou relais en temps réel (RPL-09). | Le contrat ne lie pas la requête au canal TLS d'Orion ; il revendique l'accord complet sur chaque champ signé et la gateway nommée, sous le cumul ADV-C-TLS plus ADV-G-TLS (profil composé manquant au noyau). AUT-01-P19 énonce que la requête acceptée sur une autre connexion est exactement celle d'Orion pour la gateway visée ; AUT-01-E02 montre le relais ; l'absence de liaison de canal est une limite explicite. Pour AUT-02 : la confirmation et le commit sont liés aux messages précédents (AUT-02-P05) ; la liaison de canal n'est pas revendiquée. | AUT-01-P19, AUT-01-P05, AUT-01-P09, AUT-02-P05 |
| H-03 | FIL-02 : séparation des domaines entre confirmation et commit (RPL-18). | FIL-02-P02 (octets signés de la confirmation et du commit distincts pour un même couple), FIL-02-P01 (contexte et préfixe par type), FIL-02-P07 (domaines sans préfixe commun) ; AUT-02-P04 et P11 (domaine attendu à l'acceptation). | FIL-02-P02, FIL-02-P01, FIL-02-P07, AUT-02-P04, AUT-02-P11 |
| H-04 | AUT-02 : un commit signé implique une confirmation acceptée de la même transaction. | AUT-02-P07 (un commit signé implique une confirmation acceptée de même transaction, challenge, génération et pair), AUT-02-P12 (génération courante du slot). | AUT-02-P07, AUT-02-P12 |
| H-05 | RPL-00 | Liaison à la gateway : MUT-02 retire la comparaison ; l'attendu corrigé est dans R-07. | AUT-01-P09 |

- Frontière AUT-03 / ETAT-03 : AUT-03 conclut sur l'ordre local d'Orion (pose complète, référence prise à la pose, lecture strictement plus récente, preuve évaluée, confirmation, puis fin après vérification du commit) ; ETAT-03 conclut que le handshake lu est celui du candidat, avec les clés et le PSK retenus. AUT-03 ne dit rien du contenu du handshake et ETAT-03 ne dit rien de l'ordre d'Orion.
- Importé : HYP-18 (lectures du backend selon le contrat d'interface) et HYP-07 pour l'ordre ; HYP-09 pour la seule fiche Cible AUT-03-P09. Aucune hypothèse H-ETAT03-* n'est importée.
- Non importé : Le contenu candidat de B09 pour H-ETAT03-* (IMP-01 plus IMP-02 plus HYP-09 en ml_kem, IMP-02 plus HYP-09 en static_psk) : aucun énoncé d'AUT-03 ne l'utilise, et il ne doit pas être équivalent à ETAT-03 ; la réserve de B09 est transmise à PROP-ETAT.
- Contenu candidat de B09 (H-ETAT03) : Non équivalent à ETAT-03 : AUT-03-P04 est vraie sur toute lecture strictement plus récente que la référence, y compris un handshake d'un autre candidat ; ETAT-03 exige en plus l'identité du handshake. Un modèle qui n'a que AUT-03 laisse donc ETAT-03 ouverte.
- Cible : AUT-03-P09 est la fiche Cible : lecture monotone du backend Linux et Windows (EXP-01, EXP-02) ; composant ouvert faute de mesure, verdict ouverte.
- Réserve N-3 de B12 : Le noyau de 19 profils ne porte pas IDE-04 sous compromission de la CA-PQ ou de l'émetteur délégué ; PROP-IDE l'énonce sous ADV-CA-PQ et ADV-ISSUER-PQ (profils du registre) dans IDE-04-P11 et IDE-03-P10, avec IDE-04-E03 pour la trace ; aucun profil ajouté au noyau (règle de sortie).
<!-- END:frontieres -->

## Révisions

<!-- BEGIN:revisions -->
| Révision | Changement | Motif |
| --- | --- | --- |
| R-01 | Arguments de modèle ajoutés ou retirés (table event_additions, contrôlée contre events.yaml). Repris de PROP-FRA : gateway g en tête de ChallengeIssued (expires_in_secs retiré) ; challenge, cible tgt, horodatage ts et terme signé req dans RequestSent (client_nonce et candidate_id_model retirés) et, après « ; », tgt, ts, req dans RequestAccepted ; gateway dans CommitSigned. Propres à PROP-IDE : gateway, challenge et terme signé resp dans ResponseSigned ; connexion, challenge, gateway et resp dans ResponseVerifiedByOrion ; connexion, challenge et gateway dans CommitVerifiedByOrion. Dans les faits de la gateway, c est le challenge de la connexion et chal(req) celui que porte la requête (AUT-01-P02 les égale) ; dans les faits d'Orion, c0 est le challenge reçu par Orion et chal(resp) celui de la réponse. | events.yaml ne distingue ni le challenge de la connexion de celui de la requête, ni la gateway visée de la gateway servante, ni l'objet signé de ses champs ; sans ces arguments l'accord d'AUT-01 n'est pas énonçable champ par champ. Proposition SG-3 à SPEC-EVENTS. |
| R-02 | Le troisième argument d'AdversaryMessageInjected est l'origine (AUT-01-E02 : origine s0). RequestChecksPassed n'est employé que dans le sens des rangs 1 à 11 réussis (littéral ranks_1_11, FIL-01-P09). Le deuxième argument de RequestRejected est un rang de la liste fermée stages (liste fermée conventions.stages de PROP-FRA : challenge, forms, freshness, target, wireguard_key, floor, certificate, fingerprint, signature, cache, concurrency, reservation, protocol, peer, confirmation, internal) : noms alignés sur les rangs du §13 étape 4 ;. RequestRejected ferme la connexion et détruit le challenge : aucune atteignabilité ne continue sur la connexion refusée. | Définitions d'events.yaml et conventions communes de B15 (revue de PROP-FRA). |
| R-03 | Prédicat honnete(p) : les événements d'Orion (RequestSent, ConfirmationSent, OrionDeclaredUp, OrionNegotiationStarted) ne sont émis que par un Orion honnête ; ce que signe un adversaire avec une clé du client n'en émet aucun. Tout énoncé dont la conclusion exige un événement d'Orion est restreint par honnete(p) ; les énoncés de la gateway sans conclusion d'Orion (IDE-02-P09, AUT-02-P07) ne le sont pas. La règle Y-09 le contrôle. | Sans la restriction, un pair admis malveillant ou un adversaire qui détient la clé ML-DSA et la clé TLS du client falsifie l'énoncé au premier pas. |
| R-04 | Les profils de adversary.profiles sont ceux du noyau de 19 profils (X-18), alternatifs sauf « cumulé ». Les profils du registre (ADV-C-TLS-WG, ADV-C-MLDSA-WG, ADV-C-GEN-MIX, ADV-G-TLS-MLDSA, ADV-CA-PQ, ADV-ISSUER-PQ) ne sont cités que dans la table compromise de chaque fiche, qui dit sous quelles divulgations l'énoncé reste revendiqué. Le cumul ADV-C-TLS plus ADV-G-TLS (relais, AUT-01-P19, AUT-01-E02) n'existe pas dans adversary.yaml : profil composé manquant, déclaré, non ajouté au noyau (règle de sortie de adversary.yaml). | Le noyau n'est pas modifié ; la revendication de chaque énoncé sous chaque divulgation du catalogue (l. 88-103) doit pourtant être dite. |
| R-05 | Réserve N-3 de B12 : le noyau ne porte pas la revendication d'IDE-04 sous compromission de la CA-PQ ou de l'émetteur délégué. Traitement : IDE-04-P01 à P10 sont des fonctions de vérification indépendantes de l'adversaire (profils du noyau ADV-PEER, ADV-NET) ; IDE-04-P11 énonce la revendication sous ADV-CA-PQ et ADV-ISSUER-PQ (profils du registre, hors noyau, nommés dans la table compromise) par comparaison à l'empreinte admise ; IDE-03-P10 la porte côté Orion pour un état de confiance fixé ; IDE-04-E03 en montre la trace. Aucun profil n'est ajouté au noyau. | Limite de B12 portée par l'énoncé et par une atteignabilité, non par une extension du noyau. |
| R-06 | Les énoncés de FIL-02, AUT-01-P20 et AUT-01-P21 visent l'encodage normatif du §8 (clés WireGuard, empreintes et engagement HMAC décodés sur 32 octets, sans longueur) tout en restant exacts pour l'encodage du code, qui signe le texte base64 ou hexadécimal précédé d'une longueur pour le certificat, la requête et la réponse (écart (a), rapporté, non corrigé). | Le contrat prime (DEC-16) ; l'écart est transmis aux fiches (FIX-01) et à PROP-CLE pour l'info HKDF. |
| R-07 | AUT-01-P09 reprend MUT-02 de mutation-lot.yaml avec l'attendu corrigé : retirer la comparaison de la gateway à la cible contredit AUT-01-P09 et FRA-02-P04, sous ADV-PEER ou sous une rotation sans adversaire comme sous le relais ; AUT-01-P19 reste établie sous cette mutation (l'accord complet tient). | Revue de PROP-FRA (I-3) : la mutation n'exige pas le relais ; reprise de la correction pour l'accord de bout en bout. |
| R-08 | FIL-01-P09 et FIL-03-P06 sont des énoncés d'état distincts des énoncés de fonction ; FIL-01-P09 n'a aucun porteur TLA dans TASK-REGISTRY (aucun TLA ne liste FIL-01) : elle est portée par RUST-05 et RUST-01 seulement, nature déclarée Fonctions. | « Rejeté avant mutation du slot » est un énoncé sur la suite des événements, non sur une fonction ; la table des porteurs ne le couvre pas. |

| Événement | Arguments ajoutés | Arguments retirés |
| --- | --- | --- |
| ChallengeIssued | gateway | expires_in_secs |
| RequestSent | challenge, target, timestamp, req | client_nonce, candidate_id_model |
| RequestAccepted | target, timestamp, req |  |
| ResponseSigned | gateway, challenge, resp |  |
| ResponseVerifiedByOrion | connection, challenge, gateway, resp |  |
| CommitSigned | gateway |  |
| CommitVerifiedByOrion | connection, challenge, gateway |  |
<!-- END:revisions -->

## Ambiguïtés

<!-- BEGIN:ambiguites -->
| Ambiguïté | Lecture retenue |
| --- | --- |
| AMB-22 | Instant de la fenêtre de validité d'un certificat PQ : l'horloge murale du vérificateur à l'instant de la vérification (IDE-04-P07) puis au commit (IDE-04-P10). |
| AMB-96 | Bornes de la fenêtre incluses des deux côtés (not_before ≤ now ≤ not_after), comme le code ; la lecture exclusive en fin de fenêtre refuserait plus tôt et n'est pas la plus défavorable à la sécurité. |
| AMB-67 | « Génération » : une admission (empreinte TLS, empreinte PQ) d'un pair, numérotée par cert_generation (IDE-03-P01) ; la génération du slot (AUT-02-P06) est le compteur de ETAT-01, distinct. |
| AMB-68 | « Activation » : activation_at de la rotation ; avant elle seule la génération active est admise, de activation_at à not_after les deux (IDE-03-P04). |
| AMB-70 | Feuilles actives et suivantes d'Orion : une paire (TLS, PQ) autorisée ; la feuille PQ visée est celle appariée à la feuille TLS observée (IDE-03-P13). |
| AMB-62 | Valeurs d'encodage non définies (role:u8, mode:u8) : FIL-02-P04 à P06 les traitent comme des octets d'un domaine fermé de valeurs bien formées ; les valeurs autres sont refusées par FIL-01-P06. |
| AMB-66 | Document .orion signé sur sa forme JCS : hors de ce lot (PROP-ENR) ; FIL-02 ne le couvre pas. |
| AMB-75 | Refus d'identifiant nul : population la plus défavorable, toutes les trames qui portent un identifiant (FIL-01-P07). |
| AMB-76 | « Clé WireGuard valide » : 32 octets décodés canoniquement (FIL-01-P03, P04) ; la validité algébrique n'est pas énoncée. |
| AMB-78 | Entiers JSON sous forme de tableau : non couverts ; seules les chaînes ont une représentation canonique énoncée (FIL-01-P03). |
| AMB-81 | Liaison des signatures : l'accord d'AUT-01 porte sur chaque champ signé, la gateway concluant sur Orion et Orion sur la gateway, sous honnete(p) pour la requête. |
| AMB-93 | Valeur 0 d'un mode : refusée par FIL-01-P06 (mode inconnu). |
| AMB-23 | Bornes [1, 45] incluses des deux côtés, jamais écrêtées (FIL-03-P01). |
| AMB-45 | Même question que CT-52 : les contrôles FIPS 203 et 204 d'entrée sont lus comme contrôles de forme du décodage (lecture A) ; sous la lecture B, FIL-01-P05 est rapportée avec réserve. |
| CT-52 | Lecture A (voir AMB-45). |
| AMB-38 | Aucun énoncé ne dépend du code public d'un refus. |
| AMB-01 | Séquence du handshake : pose, référence, lecture, preuve, confirmation (AUT-03-P01 à P04) ; le contenu du handshake relève d'ETAT-03. |
| AMB-02 | Instant de pose : retour de l'installation complète (OrionProfileInstalled partial = false) ; la référence est prise ensuite (AUT-03-P03). |
| AMB-03 | « Strictement postérieur » : newer(hv,rv,k) ; avec k = never, toute lecture non nulle suffit (AUT-03-P04). |
| AMB-05 | Même observation des deux côtés : non affirmée ; D-56 fixe pour Orion « aucun handshake » ou « inconnue », l'inconnue faisant échouer la preuve (AUT-03-P05). |
| AMB-26 | Trois numérotations d'étapes : les énoncés citent les sections du contrat, non les numéros d'étape, sauf §13 étape 4 pour les rangs. |
| AMB-89 | Deux attentes du commit : l'attente d'Orion (5 s, §4.5 ligne ajoutée par D-47, énoncée en AUT-03-P07 et P08 comme borne nommée, valeur non relue) et le délai laissé au client par la gateway (5 s informatif, aucun énoncé). |
| AMB-04 | Sans effet sur ces énoncés : la concurrence entre transactions d'un même pair relève d'ETAT-01. |
| CT-RPL09 | Le contrat ne lie pas la requête au canal TLS d'Orion (§8 : TLS n'est pas l'ancre PQ) : lecture retenue, AUT-01-P19 et la limite correspondante. |
<!-- END:ambiguites -->

## Limites

<!-- BEGIN:limites -->
- Énoncés seulement : aucun modèle exécuté, aucun verdict ; la falsifiabilité des mutations personnalisées n'est pas vérifiée par exécution.
- Le texte des énoncés n'est pas analysé par un outil logique : le validateur contrôle les noms et le nombre d'arguments des événements (X-17), les noms libres (Y-05), la restriction honnete (Y-09) et la forme des tables ; il ne contrôle pas la correction des formules ni l'effet réel des mutations.
- RPL-09 (relais en temps réel vers la gateway nommée) : limite explicite. Le contrat ne revendique aucune liaison de la requête au canal TLS d'Orion et AUT-01 n'énonce pas s = s0. Il revendique l'accord complet sur chaque champ signé, y compris la gateway nommée (AUT-01-P05, P09, P19). Le relais exige les deux clés TLS (gateway et client) ; avec une seule il n'obtient ni le challenge de la gateway ni la signature de la réponse. Le cumul ADV-C-TLS plus ADV-G-TLS manque à adversary.yaml (R-04). AUT-01-E02 montre la trace ; elle ne contredit aucun énoncé.
- Écart (a) contrat / code : le §8 impose des clés, empreintes et engagement HMAC décodés sur 32 octets sans longueur ; le code signe leur texte avec une longueur u32 pour le certificat, la requête et la réponse (authentication.rs:6-87), et l'info HKDF (derivation.rs) emploie K_O et K_H en texte avec longueur u16 alors que le §10.2 dit K_O:32 || K_H:32. Les deux encodages restent injectifs. L'empreinte PQ du code diffère donc de la définition du §8.1. Transmis à FIX-01 et à PROP-CLE.
- Écart (b) : PqCertificate::verify (messages.rs:70-118) ne contrôle pas la durée maximale de 825 jours du §3.4 (appliquée à l'émission seulement) ; il exige not_after > not_before, plus strict que le contrat.
- Écart (c) : la vérification de la réponse accepte une leaf gateway auto-signée dont l'empreinte est épinglée ; le §3.4 la refuse. Borné à un profil sans domaine de confiance.
- Écart suspecté (d), non vérifié par test : la révocation d'urgence d'un client (heliosd astra.rs) marque le registre seul ; les empreintes de network.toml, écrites à l'admission, ne sont jamais mises à jour ; la résolution de négociation retombe sur network.toml quand le registre ne résout plus l'identité. Une génération d'enrôlement retirée ou révoquée apparaîtrait encore admise sans `peer remove`. IDE-03-P02, P03, P06 et P07 sont énoncées pour que ce comportement les réfute. À fiche et à essai par la session hôte.
- Aucun TLA ne porte FIL-01 dans TASK-REGISTRY : FIL-01-P09 est portée par RUST-05 et RUST-01 seulement (R-08).
- Séparation des domaines (RPL-18) : confirmation et commit sont signés par deux clés différentes (client, gateway) ; la séparation ne devient observable qu'en cas de clé partagée. FIL-02-P02 l'énonce sur les octets ; sa mutation n'est contredite dans Tamarin que si les deux signataires sont fusionnés.
- static_psk : chaque fiche dit si elle est énonçable (NV-01, NV-02). Les énoncés d'Orion supposent un profil static_psk côté Orion (NV-02), probablement inatteignable par l'import : population possiblement vide.
- Rust : ancres lues à f9555c87 pour les fiches « examinée » seulement ; aucun test exécuté ; les fiches sans ancre sont « non_examinée ».
- Recoupement des traces et des énoncés (convention 4 de la revue de PROP-FRA) : chaque -Enn a été relu contre chaque -Pnn du registre et chaque -Pnn contre la trace la plus courte de chacun de ses profils ; les contradictions trouvées sont listées dans le rapport de tâche, pas dans le registre.
- La liste des rangs de refus (stages) est celle de conventions.stages de PROP-FRA (état non commité au moment de la lecture) ; à relire à la fusion.
<!-- END:limites -->

## Réserves transmises

<!-- BEGIN:reserves -->
| Destinataire | Réserve transmise |
| --- | --- |
| PROP-ETAT | ETAT-03 : la preuve par handshake (le handshake lu est celui du candidat, avec les clés et le PSK retenus) n'est pas dans AUT-03 ; le contenu candidat de B09 pour H-ETAT03-* (IMP-01 plus IMP-02 plus HYP-09) ne doit pas être équivalent à ETAT-03 ; AUT-03 n'importe que HYP-18 pour l'ordre (voir la frontière). |
| PROP-ENR | FIL-02 : octets signés des invitations, demandes et document .orion (§15.3, AMB-66) non couverts ici. |
| PROP-CLE | CLE-01 : l'info HKDF du code (K_O, K_H en texte avec longueur u16) diffère du §10.2 (K_O:32 \|\| K_H:32), et l'engagement HMAC hexadécimal décodé en 32 octets : voir l'écart (a). |
| PROP-OBS | OBS-01 : le message de refus d'un doublon d'empreinte nomme les deux clés WireGuard (config.rs) ; codes publics de refus non énoncés. |
| FIX-01 | Écart (a) encodage signé et empreinte PQ ; écart (b) durée de 825 jours non contrôlée à la vérification ; écart (c) leaf gateway auto-signée acceptée ; test à écrire : un rejeu du challenge d'une autre connexion qui atteint la gateway (écrire la trame avec write_frame). |
| FIX-02 | Écart suspecté (d) : révocation d'urgence et retrait d'une génération d'enrôlement sans effet sur network.toml (essai de rotation puis de révocation) ; D-12 : la révocation relue au commit n'est pas testée. |
<!-- END:reserves -->
