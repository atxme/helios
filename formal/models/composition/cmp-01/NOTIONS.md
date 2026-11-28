# CMP-01 — Carte des notions de sécurité et chaîne de composition

Livrable bibliographique du lot B50. Rien ici n'établit ni ne réfute une propriété d'Helios ; les cases de la grille finale
ne sont pas des verdicts. Les ID `S..` renvoient à `CORPUS.md` et `sources.yaml` (niveaux : consultée, résumé seulement,
non consultée, introuvable). Les énoncés marqués « lecture du producteur » sont des reformulations non transcrites d'un
énoncé formel : à revérifier par la relecture. Date de consultation : 2026-11-28. Notation : PSK, TR (clés de transport),
TC (trafic capturé).

## 1. Définitions rattachées à leur source

| ID | Notion | Définition (courte) | Source et repère | Niveau | Modèle |
| --- | --- | --- | --- | --- | --- |
| N1 | KEM IND-CPA / IND-CCA2 | Le secret encapsulé est indistinguable d'un secret uniforme pour un adversaire passif (CPA) ou pouvant faire décapsuler des chiffrés de son choix (CCA) ; reformulation de l'expérience décrite en texte | S03 §2.3 (Fig. 2 et 3, texte « Active adversaries and IND-CCA ») ; S01 §3.2 pour l'énoncé de croyance sur ML-KEM | consultée | classique ; QROM selon S24, S26, S27, S28 (résumés) ; ROM mécanisé S29 (résumé) |
| N2 | Liaison de KEM (binding) | Le secret partagé détermine d'autres valeurs (chiffré, clé publique) ; variantes LEAK (clés honnêtes divulguées) et MAL (clés manipulées par l'attaquant), K-CT et K-PK | S30 (résumé : notions et hiérarchie) ; S31 (résumé : ML-KEM est LEAK-BIND-K-CT et K-PK, pas MAL-BIND) | résumé seulement | computationnel et symbolique (Tamarin) |
| N3 | PRF, PRF « swap », dual-PRF | PRF : HMAC clé secrète en première entrée. Swap : la clé secrète est en position de message, première entrée choisie par l'adversaire ; dual = les deux | S12 (résumé) ; S09 (résumé) pour PRF sous la seule hypothèse sur la compression | résumé seulement | standard ; QROM pour HMAC/NMAC : S13 (résumé) |
| N4 | MAC (HMAC/NMAC) | Infalsifiabilité sous attaque à messages choisis, de NMAC sous hypothèses sur compression et collision faible | S08 Théorème 4.1 | consultée | standard |
| N5 | Extracteur computationnel, sécurité d'un KDF (Krawczyk) | Un KDF extract-then-expand dont la sécurité s'appuie sur l'extraction (sel public, IKM d'entropie suffisante) puis le pseudo-aléa de HMAC ; indépendance sel/IKM | S06 (résumé : définition annoncée, « first general and rigorous definition ») ; S05 §3.1, §3.4 (conditions d'usage) | S06 résumé seulement ; S05 consultée | standard + hypothèses sur la fonction de compression ; ROM pour certains scénarios |
| N6 | Séparation de domaines par `info` | `info` lie la sortie à un contexte (protocole, identités) | S05 §3.2 ; S04 §5.1 (FixedInfo/Context) | consultée | usage normatif, pas de théorème lu |
| N7 | HMAC comme engagement (hiding/binding) | Aucune définition ni résultat trouvés ; S07 §6 limite la résistance aux collisions au cas à valeur initiale secrète et aléatoire | S07 §6 ; S47 introuvable | consultée (S07), introuvable (S47) | n/a |
| N8 | EUF-CMA / SUF-CMA (signature) | SUF-CMA : pas de nouvelle signature valide même sur un message déjà signé | S02 §3.1 (« designed to be » SUF-CMA), §1 (« believed » fortement infalsifiable) | consultée | norme, croyance affichée |
| N9 | Échange de clé authentifié, jeux BR / eCK-PFS-PSK / multi-stage / ACCE | BR : indistinguabilité de la clé de session avec appariement ; eCK-PFS-PSK : extension d'eCK-PFS avec PSK corruptible par paire ; multi-stage : clés étiquetées par propriété ; ACCE : sécurité des messages chiffrés sous la clé | S35 (jeux BR, appariement par identifiant de session ; numéro de section non vérifié) ; S20 (modèle computationnel, eCK-PFS-PSK, repère de section non vérifié) ; S17 (résumé, source de la notion d'après S20) ; S39 (résumé, multi-stage) ; S18 chap. 1 (description du modèle ACCE) et chap. 4 (jeu où l'attaquant distingue les messages chiffrés selon un bit secret) | S35, S20, S18 consultées ; S17, S39 résumés | classique (S35, S17, S39, S18) ; QPT (S20) |
| N10 | Sécurité symbolique d'un échange | Secret = non-dérivabilité par Dolev–Yao ; secret fort = équivalence (indistinguabilité) ; accord, correspondance | S16 §3, Lemmes 1 à 7 ; S23 §4 (trace vs équivalence) | consultée | symbolique (Tamarin ; ProVerif, DeepSec) |
| N11 | Confidentialité persistante (FS) | Adversaire passif qui enregistre, puis compromet plus tard des clés statiques : les sessions passées restent secrètes si les éphémères ne sont pas compromis ; variantes weak-PFS / PFS | S16 §3.2.5 ; S20 §II.B ; S14 §7.7 (niveaux de confidentialité, faible/forte) ; S35 (modèle avec sécurité persistante) | consultée | symbolique (S16), computationnel (S20, S35) |
| N12 | Compromission de clé, schémas de corruption | États corrompu/propre/indéfini par clé statique, éphémère, PSK ; exclusion des attaques triviales | S20 §II.B ; S16 §3 (`Reveal`, Q) ; catalogue du contrat (lignes 75-113) | consultée | QPT (S20), symbolique (S16) |
| N13 | Unicité / isolation de session | Deux sessions ont des clés distinctes par fraîcheur des éphémères | S16 §3.3 et §4.3.3 (Lemmes 5, 6) ; S20 §II.B (« Session-Key Uniqueness », contre adversaires passifs) | consultée | symbolique / QPT |
| N14 | Résistance « harvest now, decrypt later » (HNDL) | Aucune définition canonique trouvée. Formulations candidates : adversaire à deux phases, A1 toujours classique puis A2 quantique (S40, légende Tab. 3, Théorème 2) ; puissance quantique variant dans le temps (S33 résumé) ; sécurité à long terme, adversaire non borné après l'exécution (S41 Déf. 4, notion plus forte). Énoncés informels de la menace : S15 §5.2, S23 §1, S21 résumé | S40, S41, S33 ; S15 | S40, S41, S15, S23 consultées ; S33, S21 résumés | jeux (S40, S33) ; pas de modèle WireGuard |
| N15 | Composition d'un échange avec un consommateur de clé symétrique | La composition est sûre si l'échange est sûr (BR) avec appariement public efficace et si le consommateur est sûr pour des clés de distribution D | S35 Théorème 1, Corollaire 1 ; S38 (résumé) ; S36 (résumé, cas où la clé sert dans l'échange) ; S37 (résumé) | S35 consultée ; autres résumés | classique, jeux |
| N16 | Combineur de KEM / hybridation | Combinaison de secrets de plusieurs KEM sûre si un composant l'est ; mélange KEM + clé pré-partagée soumis à un combineur approuvé | S32 (résumé) ; S03 §4.6.2 (« shall be used ») ; S01 §3.3 | S03, S01 consultées ; S32 résumé | ROM/standard |

## 2. Chaîne de composition visée

Les maillons sont ceux du contrat (§4.2 à 4.4, §9.2, §10). Pour chaque maillon : **Entrée** (notion requise), **Sortie** (notion fournie), **Source** (candidate, avec niveau), **Modèle**, **Trou** (résultat non fourni tel quel par une source consultée). Rien ne dit que la condition d'entrée est satisfaite par Helios.

**M0 — Authentification de l'échange (QUIC/mTLS + ML-DSA-87).**
Entrée : clé de signature non divulguée, encodage lié (HYP-02). Sortie : requête, réponse et transcription authentiques. Source : S02 §3.1 (SUF-CMA « designed to be » : croyance de la norme, niveau consultée) ; S38 (résumé : échange sûr dans un modèle à liens authentifiés puis traduit). Modèle : classique/quantique non précisé. Trou **G12** : aucune preuve de SUF-CMA de ML-DSA consultée ; mTLS classique (HYP-01) hors corpus.

**M1 — Encapsulation ML-KEM-1024 → secret partagé S (32 octets).**
Entrée : clé d'encapsulation éphémère contrôlée selon FIPS 203 §7.2, aléa DRBG de force 256 bits. Sortie : S indistinguable d'un secret uniforme (N1), éventuellement liaison (N2). Sources : S01 §3.2, §3.3, §7.2-7.3 (consultée) ; preuves de FO : S24 (ROM/QROM), S26, S27, S28 (QROM), S29 (ROM, mécanisé) — résumés. Modèle : ROM, QROM, quantique. Trous : **G10** (preuves portent sur Kyber ou une variante de FO ; l'écart avec ML-KEM, annexe C de S01, n'est pas lu ; S29 seulement en ROM) ; **G11** (liaison : LEAK-BIND seulement d'après S31, la clé ML-KEM est produite par Orion).

**M2 — Extraction : S → PRK = HKDF-Extract-SHA-512(sel de 80 octets = C‖T‖N_O‖N_H, S).**
Entrée : IKM issue d'une distribution d'entropie suffisante, sel indépendant de l'IKM et non manipulé par un attaquant (S05 §3.4) ; ici le secret est en position de message de HMAC, sel connu, partiellement choisi par les parties. Sortie : PRK pseudo-aléatoire. Sources : S06 (résumé), S12 (résumé : swap-PRF), S05 §3.1, §3.4, S04 §5 (consultées). Modèle : standard (S12), ROM possible (S06). Trous : **G1b** (la sortie de N1 est une indistinguabilité de l'uniforme, l'entrée de N5 est une min-entropie : l'enchaînement KEM → extracteur n'est lu dans aucune source) ; **G8** (HKDF quantique : seule S13, HMAC/NMAC en QROM, résumé) ; sel contenant `N_O` fournis par un pair éventuellement malveillant : S05 §3.4 donne l'exigence d'authentification des nonces, rien sur ce pair (tension T2).

**M3 — Expansion avec contexte : PSK = HKDF-Expand-SHA-512(PRK, info, 32).**
Entrée : PRK pseudo-aléatoire (clé de HMAC) ; `info` encodé sans ambiguïté. Sortie : PSK pseudo-aléatoire, séparé par contexte. Sources : S09, S10 (PRF de HMAC, résumés) ; S05 §2.3, §3.2 ; S04 §5.1 (consultées). Modèle : standard. Trou : **G9** (aucune source ne traite la séparation de domaines par `info` en théorème ; HKDF-SHA-512 vs HMAC-BLAKE2s des modèles WireGuard ; PRF de HMAC avec *quantique* : S13 seulement).

**M4 — PSK placé dans l'emplacement `PresharedKey` de WireGuard.**
Entrée des modèles WireGuard : Q secret, uniforme, indépendant des clés DH, d'au moins 256 bits d'entropie (S14 §14), fixé par paire. Sortie : mêmes propriétés que Q « pré-partagé ». Sources : S16 §4.2, §3.2.6 (Q fait persistant), S18 chap. 4 (Q tiré uniformément une fois par jeu), S20 §II.B (PSK par paire, corruptible). Trous : **G1** (PSK issu d'une KDF et non tiré uniformément : aucune source ne fait la réduction ; elle est plausible par PRF mais n'est lue nulle part) ; **G4** (PSK qui change entre handshakes et rekeys de la même paire : tous les modèles lus fixent Q ; S15 §5.2 évoque la rotation sans preuve, S22 la pratique sans preuve computationnelle).

**M5 — Mélange du PSK dans le handshake Noise IKpsk2.**
Entrée : jeton `psk` en fin du message 2, `MixKeyAndHash(psk)` (S14 §9.2, §9.4) ; WireGuard : Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s (S15 §5.4). Sortie : clé de chaîne dépendant du PSK et des DH. Sources : S16 §3.1.5, §3.2.6 (symbolique : si Q non compromis, accord et secret même si Si, Sr, Ei, Er sont compromis) ; S18 chap. 4 (« If the pre-shared key is used and not compromised, the protocol is secure », ROM, Gap-DH) ; S17 (résumé, standard) ; S20 pour la variante à KEM, QPT. Trou **G2** : aucun résultat computationnel contre adversaire quantique pour WireGuard à X25519 avec PSK secret ; S16 modélise la perte des DH comme compromis `Reveal` (§3, préambule), pas comme calcul quantique ; S20 couvre PQ-WireGuard (KEM), pas IKpsk2 ; S23 est symbolique.

**M6 — Handshake → clés de transport.**
Entrée : handshake abouti (HYP-09), clés sélectionnées par WireGuard. Sortie : clés de session secrètes (N9/N10), unicité (N13). Sources : S16 Lemmes 1 à 7 ; S18 ; S17 (résumé). Trous : **G6** (le premier chiffré AEAD utilise la clé de session : S17 résumé, S36 résumé ; la preuve de S17 ajoute un message, celle de S16 est symbolique) ; **G3** (PSK divulgué *après* la session : S16 §3.2.6 dit seulement que, Q compromis, les propriétés DH précédentes valent ; aucune source lue ne traite l'ordre « DH cassé par un quantique puis PSK divulgué »).

**M7 — Clés de transport → trafic (AEAD).**
Entrée : clés de session secrètes. Sortie : secret et intégrité des messages (ACCE). Sources : S18 chap. 1 et chap. 4 (modèle ACCE, jeu à bit secret) ; S35, S38 (composition avec un consommateur symétrique). Modèle : classique. Trous : **G7** (secret du trafic sous adversaire quantique : S14 §15.1 donne le raisonnement des 256 bits, pas de théorème ; AEAD quantique non recherché) ; **G6** pour la composition de S35 qui suppose un consommateur dont la clé est une clé de session distinguable seulement après l'échange.

**M8 — Capture puis divulgations (HNDL), selon l'ordre des divulgations.**
Entrée : capture du handshake et du trafic pendant une session honnête ; connaissance classique ultérieure (HYP-17). Sortie visée : distinction (a) confidentialité du PSK, (b) des clés de transport, (c) du trafic capturé, selon quelles divulgations ont lieu avant, pendant, après (catalogue, lignes 75-113). Sources : N14 (S40, S33, S41) ; S15 §5.2 (menace décrite) ; S21 résumé (la clé publique statique doit aussi rester inconnue pour la protection de transition) ; S16 §3.2.5. Trous : **G3**, **G2**, **G7** ; aucune source ne formule HNDL pour un PSK symétrique feeding WireGuard ; la transposition du modèle à deux phases de S40 (conçu pour Signal) n'est pas faite.

### 2.1 Liste des trous

- **G1** PSK issu d'une KDF (non tiré uniformément) dans les modèles WireGuard (S16, S18, S20) ; **G1b** enchaînement indistinguabilité de KEM → entrée d'extracteur.
- **G2** Adversaire quantique contre la partie X25519, PSK secret : aucun résultat computationnel pour IKpsk2 ; symbolique modélisé par compromis.
- **G3** PSK ou clés divulgués *après* la session : aucune source ne traite l'ordre des divulgations en présence d'un adversaire quantique.
- **G4** PSK renouvelé ou réutilisé sur plusieurs handshakes et rekeys : modèles à Q fixe par paire.
- **G5** Mode `static_psk` : HMAC comme engagement lié au contexte, corrélation des engagements (CLE-03) : aucune source primaire (S47 introuvable) ; seule la sécurité MAC/PRF à clé uniforme secrète (S08, S09, S10, S12).
- **G6** Composition échange de clé → handshake WireGuard : la clé sert dans le handshake lui-même (S17, S36) ; S35 suppose une clé consommée par un protocole sûr pour la distribution D ; la preuve de S17 passe par un message ajouté.
- **G7** Confidentialité du trafic capturé sous adversaire quantique : pas de théorème sur ChaCha20-Poly1305 face à un quantique (non recherché) ; la protection invoquée par S14 §15.1 est un raisonnement de dimensionnement.
- **G8** HKDF et HMAC-SHA-512 face à un adversaire quantique : S13 (résumé) seulement ; pas de résultat sur extraction.
- **G9** Séparation de domaines par `info` : usage normatif (S05 §3.2, S04) sans théorème lu ; HKDF-SHA-512 ≠ HMAC-BLAKE2s des modèles.
- **G10** Écart entre les preuves de Kyber/FO (S24 à S29) et ML-KEM normalisé (S01) ; preuve mécanisée en ROM seulement (S29).
- **G11** Liaison : ML-KEM LEAK-BIND mais non MAL-BIND (S31) ; usage du ciphertext hors `info`.
- **G12** Authentification ML-DSA-87 : SUF-CMA affichée par la norme (S02), aucune réduction lue.
- **G13** Rekeys et horloges WireGuard (HYP-09, HYP-15) : section sur les temporisations de S15 non lue.

## 3. Grille demandée par l'arbitrage B01 (N7)

Chaque case : **source candidate** + repère, **source partielle** (ce qui manque) ou **aucune source trouvée**. Ce ne sont pas des verdicts. Pour `static_psk`, l'arbitrage retient qu'aucune revendication post-quantique n'est portée par la négociation ; les cases ci-dessous décrivent seulement l'état des sources.

| Objet | Mode | Symbolique | Computationnel |
| --- | --- | --- | --- |
| PSK | `ml_kem` | **Source partielle** : S23 (consultée, SAPIC+ ; PQ-WireGuard*, Hybrid-WireGuard, §5) et S30 (résumé, bibliothèque Tamarin de KEM) modélisent des échanges à KEM ; manque : le schéma ML-KEM dans QUIC/mTLS, l'extraction/expansion HKDF avec contexte, S dérivé du transcript. | **Source partielle** : KEM S01 §3.2 + S24 à S29 (résumés) ; extraction S05 §3.4 + S06, S12 (résumés) ; composition S35 Th. 1. Manque : théorème ML-KEM → HKDF avec sel à nonces → PSK, extraction/PRF face à un quantique (G8), liaison (G11), authentification ML-DSA (G12). |
| PSK | `static_psk` | **Source partielle** : S16 §3.2.6 traite Q comme secret frais ; manque : l'engagement HMAC lié au contexte et la corrélation (CLE-03). | **Aucune source trouvée** pour HMAC comme engagement (S47 introuvable) ; partielle : MAC/PRF à clé uniforme secrète S08 Th. 4.1, S09, S10, S12 (résumés) ; manque : hiding/binding, clé de faible entropie. |
| TR | `ml_kem` | **Source candidate** (WireGuard classique, Q frais) : S16 §3.2.6, Lemme 4, §3.2.5 (consultée) ; manque : Q dérivé, Q renouvelé (G4), divulgation tardive (G3). | **Source partielle** : S18 chap. 4 « Session Cleanness » (ROM, Gap-DH, classique) ; S20 Th. 1 (QPT mais PQ-WireGuard à KEM) ; S17 (résumé). Manque : adversaire quantique contre X25519 + PSK (G2). |
| TR | `static_psk` | **Source candidate** : mêmes S16 §3.2.6, Lemme 4 (Q = PSK configuré, secret frais) ; aucune revendication PQ par la négociation. | **Source partielle** : S18 chap. 4, S17 (résumé) ; manque : PSK d'entropie opérateur (HYP-19), quantique (G2). |
| TC | `ml_kem` | **Source partielle** : S16 prouve le secret des *clés* de session (Lemme 4) et la FS §3.2.5, pas du trafic ; manque : lien clés → trafic, HNDL à PSK symétrique (G7). | **Source partielle** : S18 chap. 1 et 4 (ACCE, secret des messages, classique) ; composition S35 Th. 1 ; notions HNDL S40 Th. 2 (Signal), S33 (résumé). Manque : adversaire quantique à deux phases pour WireGuard avec PSK (G2, G3, G7). |
| TC | `static_psk` | **Aucune source trouvée** pour une revendication post-quantique sur le trafic capturé en mode PSK statique ; S16 §3.2.6 donne le cas général Q secret (partielle). | **Aucune source trouvée** au-delà du cas classique de S18 chap. 1 et 4 ; l'arbitrage (N7) n'y attend aucune revendication post-quantique par la négociation. |

Lecture : les trois premières cases `ml_kem` en colonne « Computationnel » combinent des sources de modèles différents (standard, ROM, QROM, QPT) ; leur assemblage est précisément ce que CMP-02 à CMP-05 doivent instruire.
