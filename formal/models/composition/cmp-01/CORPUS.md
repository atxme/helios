---
task: CMP-01
batch: B50
repo_sha: 9f5b3802d680f9469fab033f04c9c658e264307c   # tête de formal-v5/cmp-01 à la lecture des entrées
inputs:
  - {path: docs/specification/NEGOCIATION-DE-CLE-V5.md, git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed}   # lignes 606-732 et 1351-1508 seulement
  - {path: docs/specification/VERIFICATION-FORMELLE-NEGOCIATION-V5.md, git_blob_or_sha256: d23fc20fe759ae1b4e53a98f20eabcbac26fc08f}   # lignes 75-113, 163-200, 261-275 seulement
  - {path: formal/governance/gov-review/ARBITRAGE-B01.md, git_blob_or_sha256: 3ab57208919f9c706c949fbef40fe5fb96898f01}   # ligne N7 et ligne B50 à B52
  - {path: formal/governance/tools-pin/RESULT-HEADER.md, git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5}
  - {path: formal/ACCEPTANCE-CRITERIA.md, git_blob_or_sha256: 8c04caa25a645c7a1f40e8697da6e886ad7d48cf}   # lignes Composition et Portée
tool:
  name: n/a   # lot bibliographique : aucun outil de preuve ni modèle exécuté
  version: n/a
command: >-
  n/a (lecture documentaire ; documents téléchargés hors Git sous $HELIOS_FORMAL_ARTIFACTS/cmp-01/ ;
  texte extrait par un extracteur maison de flux PDF, sans exécution du contenu ; empreintes dans sources.yaml)
bounds: >-
  47 sources recensées (S01 à S47). Pas de PDF ePrint lisible (HTTP 403 anti-robot, non contourné) :
  les sources ePrint ne sont qu'au niveau résumé. Aucune lecture de la version IEEE/Springer (accès payant ou non tenté).
verdict: ouverte
limits: >-
  Bibliographique : aucune propriété d'Helios n'est établie ni réfutée ici. Les repères ne sont donnés que pour
  les documents lus (niveau consultée) ; les extraits PDF perdent indices et exposants, donc les énoncés
  formels des théorèmes ne sont pas transcrits. Recherche du composant ML-DSA limitée à FIPS 204. Aucune
  source primaire trouvée pour HMAC comme engagement, ni pour HKDF face à un adversaire quantique (voir NOTIONS.md).
reviewer: Fable (coordinateur), à venir
artifacts:
  - {path: $HELIOS_FORMAL_ARTIFACTS/cmp-01/, sha256: "voir sources.yaml (un sha256 par document)"}
---

# CMP-01 — Corpus primaire pour ML-KEM, HKDF, PSK, WireGuard

Date de consultation de toutes les fiches : 2026-11-28. Niveaux : `consultée` (texte du document lu, repères vérifiés ;
la mention « partielle » indique que seules les parties citées ont été lues), `résumé seulement` (résumé ou page de
présentation lus), `non consultée` (citée sans lecture, à confirmer), `introuvable`. Les ID `S..` renvoient à `sources.yaml`.
Objets : **PSK** (secret de 32 octets), **TR** (clés de transport WireGuard), **TC** (trafic capturé). Catalogue : HYP-xx, CLE-xx
(`VERIFICATION-FORMELLE-NEGOCIATION-V5.md`). Convention : « repère: non vérifié » = résultat annoncé par un résumé, numéro de théorème non lu.

Effectifs : 17 consultées, 24 résumés seulement, 5 non consultées, 1 introuvable.

## A. KEM : ML-KEM, transformée de Fujisaki–Okamoto, liaison

### S01 — FIPS 203 (NIST, 13 août 2024) — consultée
- Réf. : NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, doi:10.6028/NIST.FIPS.203. Norme, pas une preuve.
- Modèle : spécification ; la sécurité est affirmée comme croyance.
- Établi (repères lus) : §3.2 « ML-KEM is believed to satisfy so-called IND-CCA2 security » (FO, citations [1,4,13,14]) ; §3.3 reprend « ML-KEM is an IND-CCA2-secure KEM » et ajoute « a combined KEM that includes ML-KEM as a component might not meet IND-CCA2 security » ; §3.3 : si une dérivation est nécessaire, les clés finales « shall be derived » selon SP 800-108 ou SP 800-56C ; secret partagé de 256 bits ; §3.2 : ML-KEM-1024 = catégorie 5 ; §7.2 « Encapsulation key check » (contrôles de type et de modulus), §7.3 « Decapsulation input check » ; §6.3/Alg. 18 « implicit rejection » ; §8 Tables 2-3 : ML-KEM-1024, ek 1568, dk 3168, ct 1568, K 32 octets ; Annexe C « Differences From the CRYSTALS-KYBER Submission ».
- Hypothèses requises : aléa approuvé (SP 800-90A/B/C) de force ≥ 256 bits pour ML-KEM-1024 (§3.3, Table 2).
- Non établi : aucune preuve ni borne ; propriétés de liaison (binding) non traitées ; rien sur la composition avec une KDF à transcription hors renvoi à SP 800-56C.
- Pertinence : PSK ; HYP-03, HYP-19, CLE-02, CLE-04. Le texte nuance « believed » (§3.2) et « is » (§3.3).

### S24 — Hofheinz, Hövelmanns, Kiltz, « A Modular Analysis of the Fujisaki-Okamoto Transformation » — résumé seulement
- ePrint 2017/604 ; TCC 2017. Modèles : ROM et QROM (« we also analyze our transformations in the quantum random oracle model »).
- Établi (résumé) : boîte à outils de transformations vers IND-CCA, robuste aux erreurs de correction ; une variante part d'IND-CPA avec réduction serrée. Repère: non vérifié.
- Hypothèses : PKE faible (OW-CPA ou IND-CPA selon variante). Non établi (résumé) : propriétés de liaison.
- Pertinence : PSK (maillon encapsulation) ; HYP-03.

### S25 — Bos et al., « CRYSTALS – Kyber: a CCA-secure module-lattice-based KEM » — résumé seulement
- ePrint 2017/634 ; IEEE EuroS&P 2018, doi:10.1109/EuroSP.2018.00032. Kyber de 2018, pas ML-KEM (voir S01, annexe C).
- Établi (résumé) : présentation d'un KEM CCA-sûr fondé sur des réseaux de modules. Repère de théorème: non vérifié.
- Pertinence : PSK ; HYP-03. Le lien entre la preuve de Kyber 2018 et le ML-KEM normalisé est à instruire (CMP-02).

### S26 — Jiang et al., « IND-CCA-secure KEM in the Quantum Random Oracle Model, Revisited » — résumé seulement
- ePrint 2017/1096 ; CRYPTO 2018, doi:10.1007/978-3-319-96878-0_4. Modèle : QROM. Établi (résumé) : transformations génériques vers IND-CCA en QROM. Repère: non vérifié.
- Pertinence : PSK (adversaire quantique) ; HYP-03.

### S27 — Hövelmanns, Hülsing, Majenz, « Failing gracefully: Decryption failures and the FO transform » — résumé seulement
- ePrint 2022/365 (prépublication). Modèle : QROM. Établi (résumé) : traite les échecs de déchiffrement ; sans rejet implicite, la borne QROM est jugée déraisonnable dans les réductions antérieures. Repère: non vérifié.
- Pertinence : PSK ; HYP-03 (ML-KEM utilise le rejet implicite, S01 Alg. 18).

### S28 — Bindel, Hamburg, Hövelmanns, Hülsing, Persichetti, « Tighter proofs of CCA security in the QROM » — résumé seulement
- ePrint 2019/590 ; TCC 2019. Modèle : QROM. Établi (résumé) : réduction serrée pour la transformée U^⊥̸ de HHK17. Repère: non vérifié. Pertinence : PSK ; HYP-03.

### S29 — Almeida et al., « Formally verifying Kyber Episode V … ML-KEM in EasyCrypt » — résumé seulement
- ePrint 2024/843 ; CRYPTO 2024. Modèle : mécanisé (EasyCrypt), **ROM**. Établi (résumé) : preuve vérifiée de la correction et de l'IND-CCA de ML-KEM, avec « the relevant variant of the Fujisaki-Okamoto transform in the Random Oracle Model (ROM) ». Repère: non vérifié.
- Non établi (résumé) : rien en QROM ; le résumé n'annonce pas de propriété de liaison.
- Pertinence : PSK ; HYP-03 (seule preuve mécanisée de ML-KEM rencontrée).

### S30 — Cremers, Dax, Medinger, « Keeping Up with the KEMs » — résumé seulement
- ePrint 2023/1933 (16 révisions ; dernière 2025-11-13 ; venue non vérifiée). Modèles : computationnel (notions) et symbolique (bibliothèque Tamarin).
- Établi (résumé) : notions de liaison (« outputs of the KEM uniquely determine, i.e., bind, other values ») ; modèles symboliques déduisant les propriétés de liaison minimales qu'un protocole exige ; le protocole d'échange de clé du papier Kyber exigerait plus que ce qui y est prouvé. Repères: non vérifiés.
- Pertinence : PSK ; HYP-03, CLE-01 (contexte lié à K), CLE-02.

### S31 — Schmieg, « Unbindable Kemmy Schmidt » — résumé seulement
- ePrint 2024/523 (prépublication). Établi (résumé) : rappelle que S30 montre ML-KEM « LEAK-BIND-K-CT and LEAK-BIND-K-PK » ; démontre que ML-KEM n'a ni MAL-BIND-K-CT ni MAL-BIND-K-PK (attaquant manipulant les clés). Repère: non vérifié.
- Pertinence : PSK ; HYP-03, CLE-01. Voir « Tensions », T4.

### S32 — Giacon, Heuer, Poettering, « KEM Combiners » — résumé seulement
- ePrint 2018/024 ; PKC 2018. Établi (résumé) : combineurs « (CCA) secure as long as at least one of the ingredient KEMs is ». Les preuves exigent parfois des modèles idéalisés. Repère: non vérifié.
- Pertinence : PSK ; HYP-03, HYP-14. Concerne la combinaison de KEM, pas le mélange KEM → PSK → DH de WireGuard.

## B. Normes de KDF, HKDF, HMAC

### S04 — NIST SP 800-56C Rév. 2 (août 2020) — consultée (partielle)
- doi:10.6028/NIST.SP.800-56Cr2. §5 « Two-Step Key Derivation » : extraction (MAC auxiliaire HMAC-hash ou AES-CMAC, Table 4/5) puis expansion ; §5.1 (fin) : « RFC 5869 specifies a version of the above extraction-then-expansion » ; §8 (sel et MAC d'extraction ; sel aléatoire préféré, renvoi à RFC 5869 §3.1).
- Non établi : conformité du découpage `salt`/`info` d'Helios à la norme (non examinée) ; rien sur l'usage avec un secret KEM autre que le renvoi de S01 et S03.
- Pertinence : PSK ; HYP-14, CLE-01.

### S03 — NIST SP 800-227 (septembre 2025) — consultée (partielle)
- doi:10.6028/NIST.SP.800-227. §2.3 « Theoretical Security of KEMs » (IND-CPA, IND-CCA, Fig. 2 et 3) ; §4.3 « Post Processing of the Shared Secret Key » (« KEMs by definition output a key that is ready to use », dérivation parfois requise, SP 800-56C/108/133) ; §4.6 « Multi-Algorithm KEMs and PQ/T Hybrids », §4.6.2 « Approved Key Combiners » : pour des schémas pouvant inclure des clés pré-partagées, « an approved key combiner … shall be used » ; §4.6.3 considérations de sécurité des schémas composites ; exigences RM1 à RM5 (RM3 : assurance de propriété d'une clé d'encapsulation statique, RM5 : intégrité du canal) ; §5.2 exemples d'établissement de clé authentifié.
- Non établi : aucune preuve ; pas de traitement de la liaison de KEM lu.
- Pertinence : PSK ; HYP-03, CLE-01, CLE-02 ; contexte normatif du mélange KEM + clé pré-partagée.

### S05 — RFC 5869, HKDF (mai 2010) — consultée
- Krawczyk, Eronen. Informationnel. §2.2 Extract : PRK = HMAC-Hash(salt, IKM) ; §2.3 Expand avec `info` ; §3.1 « the use of salt adds significantly to the strength of HKDF » ; §3.2 rôle de `info` (contexte, protocole) ; §3.4 « The Role of Independence » : les entrées doivent être indépendantes, et « an application needs to make sure that salt values are not chosen or manipulated by an attacker » (exemple IKE : nonces authentifiés) ; §5 renvoie à l'article de Krawczyk (S06) pour l'analyse et précise que celle-ci « does not imply the absolute security of any scheme ».
- Hypothèses : IKM tirée d'une source de distribution suffisamment entropique (§3.4) ; HMAC se comporte comme extracteur et PRF.
- Non établi : aucun théorème ; aucune borne ; rien sur adversaire quantique ; rien sur IKM issue d'un KEM.
- Pertinence : PSK ; HYP-14, CLE-01, CLE-02. Voir « Tensions », T2.

### S06 — Krawczyk, « Cryptographic Extraction and Key Derivation: The HKDF Scheme » — résumé seulement
- ePrint 2010/264 ; CRYPTO 2010. Modèle : standard + hypothèses sur HMAC ; ROM pour certains scénarios (annoncé : « minimizing these assumptions »).
- Établi (résumé) : « the first general and rigorous definition of KDFs and their security » fondée sur les extracteurs computationnels ; HKDF analysé par les propriétés d'extraction et de pseudo-aléa de HMAC. Aucun repère lu (théorèmes, rôle précis du sel, hypothèses sur la fonction de compression).
- Pertinence : PSK ; HYP-14, CLE-01, CLE-02. Source de référence à lire en texte intégral pour CMP-02 (PDF ePrint inaccessible, voir bornes).

### S07 — RFC 2104, HMAC (février 1997) — consultée
- Krawczyk, Bellare, Canetti. Informationnel. §3 clés : « Keys need to be chosen at random », clé de longueur ≥ L recommandée ; §6 : la sécurité repose sur la résistance aux collisions « limited to the case where the initial value is secret and random » et sur la propriété MAC de la fonction de compression ; renvoie à [BCK1] pour l'analyse.
- Non établi : rien sur la clé connue de l'attaquant, rien sur hiding/binding, rien sur un usage comme engagement ou comme extracteur.
- Pertinence : PSK, static_psk ; HYP-13, CLE-03.

### S08 — Bellare, Canetti, Krawczyk, « Keying Hash Functions for Message Authentication » — consultée (partielle : résumé et théorème 4.1)
- CRYPTO 1996 (version complète de juin 1996). Théorème 4.1 : NMAC est un MAC sûr si la compression à clé est un MAC et si le hachage itéré à clé est faiblement résistant aux collisions. HMAC présenté comme variante à clé unique (repère de section: non vérifié).
- Non établi : MAC seulement, pas PRF (voir S46) ; hypothèse de collision faible que S09 supprime.
- Pertinence : static_psk ; HYP-13.

### S09 — Bellare, « New Proofs for NMAC and HMAC: Security Without Collision-Resistance » — résumé seulement
- ePrint 2006/043 ; CRYPTO 2006. Établi (résumé) : HMAC est une PRF sous la seule hypothèse que la compression est une PRF. Repère: non vérifié. Modèle : standard.
- Pertinence : static_psk, HKDF-Expand ; HYP-13, HYP-14.

### S10 — Gaži, Pietrzak, Rybár, « The Exact PRF-Security of NMAC and HMAC » — résumé seulement
- ePrint 2014/578 ; CRYPTO 2014. Établi (résumé) : bornes de sécurité PRF de NMAC/HMAC (contenu précis non lu). Repère: non vérifié. Pertinence : HYP-13.

### S11 — Dodis, Ristenpart, Steinberger, Tessaro, « To Hash or Not to Hash Again? » — résumé seulement
- ePrint 2013/382 ; CRYPTO 2012. Modèle : indifférentiabilité. Établi (résumé) : HMAC avec clés arbitraires (hors usage MAC/PRF à clé uniforme secrète) présente des paires de clés faibles (« HMAC's handling of keys gives rise to two types of weak key pairs »). Repère: non vérifié.
- Pertinence : HMAC avec clé non uniforme ou fournie par l'attaquant ; HYP-13, HYP-14. Cité par S18 (théorème 4.3 de leur version complète) pour justifier HMAC-BLAKE2s comme oracle aléatoire.

### S12 — Backendal, Bellare, Günther, Scarlata, « When Messages are Keys: Is HMAC a dual-PRF? » — résumé seulement
- ePrint 2023/861 ; CRYPTO 2023. Modèle : standard, multi-utilisateur. Établi (résumé) : hypothèse dual-PRF supposée dans TLS 1.3, KEMTLS, MLS et Noise ; « HMAC is swap-PRF secure if and only if keys are restricted to sets satisfying a condition called feasibility » ; PRF pour clés de longueur arbitraire. Repères: non vérifiés.
- Pertinence : HKDF-Extract place le secret KEM en position de *message* (`HMAC(salt, S)`) : c'est le cas « swap » ; PSK ; HYP-14, CLE-01.

### S13 — Hosoyamada, Iwata, « On Tight Quantum Security of HMAC and NMAC in the QROM » — résumé seulement
- ePrint 2021/774 ; CRYPTO 2021. Modèle : QROM (fonctions de compression modélisées en oracles quantiques). Établi (résumé) : borne serrée Θ(2^{n/3}) de requêtes quantiques pour distinguer HMAC/NMAC d'une fonction aléatoire ; rappelle Song–Yun (CRYPTO 2017, qPRF). Repère: non vérifié.
- Non établi : HKDF (extraction, extracteur) ; HMAC-SHA-512 en usage concret.
- Pertinence : HKDF face à un adversaire quantique ; HYP-14. Seule source quantique sur HMAC trouvée.

### S46 — « Pseudorandom Functions Revisited: The Cascade Construction » (citée dans S07) — non consultée
- Intitulé lu dans la bibliographie de S07 ; auteurs et lieu non relevés. À lire pour la propriété PRF de HMAC (S08 ne traite que le MAC). Pertinence : HYP-13.

### S47 — Farshim, Orlandi, Roșie, « Security of Symmetric Primitives under Incorrect Usage of Keys » — introuvable
- Cité de mémoire (ToSC 2017) comme source possible sur la robustesse de clé / HMAC comme engagement. Recherche web par titre et auteurs : non retrouvé, seuls des documents qui le citent. **Aucune source primaire consultée ne traite HMAC comme engagement (hiding/binding)** ; voir NOTIONS.md, trou G5.

## C. Noise et WireGuard

### S14 — Noise Protocol Framework, révision 34 (2018-07-11) — consultée (partielle)
- Perrin, noiseprotocol.org, statut « official/unstable ». Spécification, pas de preuve.
- §9.1-9.2 : PSK traité par `MixKeyAndHash(psk)` « where psk is a 32-byte secret value provided by the application » ; §9.2 : après chaque jeton `e`, `MixKey(e.public_key)` en mode PSK ; §9.3 règle de validité : aucune donnée chiffrée après un jeton `psk` sans éphémère préalable ; §9.4 : motif **IKpsk2** (`<- s … -> e, es, s, ss ; <- e, ee, se, psk`) ; §14 « PSK reuse » (un seul algorithme de hachage, pas d'usage hors Noise) et « Pre-shared symmetric keys must be secret values with 256 bits of entropy » ; §15.1 : 256 bits « considering … quantum attacks ». §7.7 (propriétés de sécurité des charges utiles) : aucune occurrence de `psk` (recherche faite sur §7.7 et §18.2) : les propriétés tabulées ne couvrent pas les motifs PSK.
- Non établi : aucune définition formelle de sécurité ; rien sur un PSK dérivé ou changé entre handshakes.
- Pertinence : PSK, TR ; HYP-09, HYP-19.

### S15 — Donenfeld, « WireGuard: Next Generation Kernel Network Tunnel » (NDSS 2017) — consultée (copie : brouillon du 2020-06-01, numérotation §5.x ; la version NDSS numérote en chiffres romains, §V.B selon S20)
- Livre blanc, pas de preuve. §5.2 « Optional Pre-shared Symmetric Key Mode » : la clé de 256 bits s'ajoute pour « mitigate any future advances in quantum computing » ; modèle d'attaque : adversaire qui enregistre le trafic chiffré et casserait Curve25519 plus tard ; le secret est supposé oublié d'ici là ; si le PSK est compromis, les clés Curve25519 offrent encore une protection ; compromis « for the extremely paranoid » ; la section dit que le PSK permet des schémas de rotation de clés par-dessus WireGuard. §5.4 (notation) : Q = PSK, valeur nulle si le mode n'est pas utilisé ; §5.4.2 : mention de « limited degree of non-forward secret post-quantum security » pour le hachage de clé publique. Protocole : Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s.
- Non établi : aucune preuve ; la revendication post-quantique est une intention de conception.
- Pertinence : PSK, TR, TC ; HYP-08, HYP-09, HYP-17.

### S16 — Donenfeld, Milner, « Formal Verification of the WireGuard Protocol » — consultée (partielle)
- Brouillon b956944 du 2018-06-07, document ID d376f649…, probablement non évalué par les pairs. Modèle : **symbolique, Tamarin**, Dolev–Yao, DH par théorie équationnelle, mécanisé. Pas d'adversaire quantique : le compromis de clés est une action `Reveal`.
- Établi (repères lus) : §3.1.5 et §3.2.6 : si Q n'est pas compromis, accord de clé et secret de clé « even when » Si, Sr, Ei, Er sont tous compromis ; si Q est compromis, les propriétés des sections précédentes (DH) valent ; §3.2.5 confidentialité persistante : adversaire passif enregistrant, compromettant plus tard Si/Sr, sans compromettre d'éphémère ; §3 (préambule) : le mode PSK est présenté comme un complément « in the face of a quantum attacker » ; §4.2 : le PSK figure dans la partie invariante de l'état de l'agent, faits persistants créés par des règles tirant des valeurs fraîches ; §4.3.1 à 4.3.4 et Lemmes 1 à 7 (accord, secret, unicité, anonymat) ; Q absent = Q nul, « equivalent to the adversary simply knowing it ».
- Hypothèses : chiffrement/hachage parfaits ; Q = secret frais et uniforme, partagé par paire ; clés d'éphémères tirées frais.
- Non établi : propriété computationnelle ; adversaire quantique réel ; Q dérivé ou renouvelé entre handshakes ; confidentialité du trafic AEAD (secret des *clés* de session, Lemme 4).
- Pertinence : TR (symbolique), PSK ; HYP-08, HYP-09, HYP-17.

### S17 — Dowling, Paterson, « A Cryptographic Analysis of the WireGuard Protocol » — résumé seulement
- ePrint 2018/080 ; ACNS 2018, LNCS 10892, pp. 3-21 (venue lue dans la bibliographie de S23). Modèle : computationnel, standard (hypothèses « standard »), classique.
- Établi (résumé) : preuve d'authentification et d'indistinguishabilité de clé du composant d'échange de clé *après ajout d'un message* ; observation que le premier chiffré AEAD, calculé avec la clé de session, « rules out a proof of session key indistinguishability for WireGuard's key exchange component ». S20 rapporte qu'il introduit la notion eCK-PFS-PSK (extension d'eCK-PFS aux clés pré-partagées). Repères: non vérifiés.
- Pertinence : TR, PSK ; HYP-09 ; frontière de composition (voir NOTIONS.md, maillon 6). PDF inaccessible (403).

### S18 — Lipp, « A Mechanised Computational Analysis of the WireGuard VPN Protocol » (thèse de master KIT/Inria, nov. 2018) — consultée (partielle)
- Version précurseur de S19, **document distinct** de l'article EuroS&P. Modèle : computationnel, **ROM**, classique, mécanisé (CryptoVerif) ; résultats exprimés en requêtes CryptoVerif, pas en théorèmes numérotés. HMAC-BLAKE2s traité comme oracle aléatoire via un résultat d'indifférentiabilité de Dodis et al. (« Theorem 4.3 » de [26] dans la thèse, version complète de S11 ; chapitre non vérifié).
- Établi (repères lus) : chap. 4, « Session Cleanness » (p. 75) : quatre DH et le PSK contribuent à la clé de session ; « If the pre-shared key is used and not compromised, the protocol is secure » ; sinon la sécurité repose sur Gap-DH ; le challenger tire le PSK uniformément au début du jeu et fixe Q = psk ou Q = 0 ; sécurité de type ACCE (chap. 1 pour la description du modèle ; chap. 4 : le code du jeu ne chiffre pas selon le bit secret dans les scénarios de compromis triviaux, d'où un secret des messages chiffrés) ; modèle de compromis dynamiques (chap. 4).
- Hypothèses : Gap-DH sur Curve25519, ROM pour HMAC-BLAKE2s, PSK uniforme tiré une fois par jeu.
- Non établi : adversaire quantique ; PSK non uniforme ou renouvelé ; la section « Future Work » liste identité cachée et unicité de session comme restants (chap. 5).
- Pertinence : TR, TC (secret des messages) ; HYP-08, HYP-09.

### S19 — Lipp, Blanchet, Bhargavan, « A Mechanised Cryptographic Proof of the WireGuard VPN Protocol » (EuroS&P 2019) — non consultée
- Référence et DOI relevés dans un résultat de recherche (IEEE, HAL hal-02396640), à confirmer. D'après S20 §I.B, la preuve est en ROM et un passage au QROM serait nécessaire pour la traduire à PQ-WireGuard. Substitué ici par S18 (même auteur, version thèse).

### S20 — Hülsing, Ning, Schwabe, Weber, Zimmermann, « Post-quantum WireGuard » (IEEE S&P 2021) — consultée (partielle ; version auteurs du 2021-06-16, pas la version IEEE)
- ePrint 2020/379. Modèles : **computationnel standard avec adversaire QPT** (Théorème 1, annexe F) + symbolique Tamarin (§IV.B, annexe C). Protocole : PQ-WireGuard, où les DH sont remplacés par des KEM, **pas** WireGuard à X25519.
- Établi (repères lus) : §I : le PSK de WireGuard vise l'adversaire qui enregistre aujourd'hui et attaque plus tard avec un ordinateur quantique ([1, Sec. V.B]) ; §II.B : clé de session pseudo-aléatoire si les parties partagent un PSK non corrompu, ou si chaque partie a au moins un secret non corrompu ; authentification : cas triviaux exclus si les secrets à long terme d'Alice et tous les PSK Alice–Bob sont corrompus ; **Théorème 1** : pqWG est eCK-PFS-PSK-sûr, avantage borné par les avantages dual-PRF (prf et prf-swap sur la KDF), IND-CCA du KEM statique, IND-CPA du KEM éphémère, auth-AEAD ; §II.B : PSK par paire, corruptible, secrets éphémères = tout l'aléa.
- Non établi : sécurité du protocole WireGuard classique à X25519 + PSK face à un quantique ; PSK dérivé ; renouvellement du PSK entre sessions ; hypothèse « clés publiques non connues de l'adversaire » pour la variante de hachage de S21.
- Pertinence : TR, PSK ; HYP-03, HYP-09, HYP-14 (dual-PRF), CLE-02.

### S21 — Appelbaum, Martindale, Wu, « Tiny WireGuard Tweak » — résumé seulement
- ePrint 2019/482 ; AFRICACRYPT 2019, LNCS 11627, pp. 3-20 (venue lue dans la bibliographie de S23). Établi (résumé) : un adversaire futur doté d'un ordinateur quantique, du trafic WireGuard historique et de la clé publique statique de l'utilisateur peut « likely » déchiffrer ; correctif sans octet de plus, sécurité de transition « for any WireGuard user who does not publish their long-term static public key ». Repère: non vérifié.
- Pertinence : TC, HNDL sans PSK ; HYP-17. Contexte : la protection quantique du premier handshake dépend aussi de la confidentialité de la clé publique statique.

### S22 — Varner, Lipp, Zaeske, Schmidt, Dua, « Rosenpass » (whitepaper, version 9e72f1e du 2026-10-19) — consultée (partielle)
- Document technique non évalué par les pairs ; URL non versionnée. Modèle : analyse symbolique ProVerif dans le dépôt du projet (non consultée) ; « We are working on a cryptographic security proof using CryptoVerif » (résumé du document) : pas de preuve computationnelle annoncée comme faite.
- Établi (repères lus, §1 « Security » et résumé) : Rosenpass produit une clé partagée post-quantique toutes les deux minutes, injectée dans WireGuard comme PSK ; l'autre application doit accepter un PSK et fournir « cryptographic security based on the pre-shared key alone » ; secret par KEM (Kyber, Classic McEliece) ; authenticité reposant sur Classic McEliece seul ; PSK optionnel en entrée ; confidentialité persistante reposant sur Kyber et l'effacement ; « the hybrid Rosenpass/WireGuard setup recommended for deployment is still vulnerable » à l'attaque par perturbation d'état.
- Non établi : sécurité de la composition Rosenpass → WireGuard ; aucune borne ; la fonction de hachage à clé par défaut est une construction que le document qualifie lui-même d'« incorrect HMAC » avec BLAKE2b (§2.1.1).
- Pertinence : PSK ml_kem (architecture la plus proche), HYP-09, CLE-02.

### S23 — Lafourcade, Mahmoud, Ruhault, Taleb, « A Tale of Two Worlds, a Formal Story of WireGuard Hybridization » (USENIX Security 2025) — consultée (partielle)
- ePrint 2025/1179. Modèle : **symbolique** (SAPIC+ vers ProVerif, DeepSec, Tamarin), PQ-WireGuard, PQ-WireGuard*, Hybrid-WireGuard. Pas de preuve computationnelle propre (résumé : « We formally prove that Hybrid-WireGuard is secure » dans le modèle symbolique).
- Établi (repères lus) : §1 : motivation « store-now-decrypt-later » ; §2 (Related Work) : description de Rosenpass comme PSK régénéré toutes les deux minutes, « this pre-shared key can be generated using any uncompromised secure channel » ; solution « KEM dans le tunnel WireGuard » = sécurité PQ contre l'adversaire passif seulement, le handshake restant vulnérable à un adversaire actif capable de casser les DH ; §4 (propriétés) : secret fort (équivalence) vs secret (trace) ; §5.2 : attaque UKS sur PQ-WireGuard (erreur trouvée dans la preuve symbolique de S20) corrigée ; table 3 : propriétés comparées à [38,39,59] (WireGuard), [51] (PQWG), [76] (Rosenpass).
- Non établi : WireGuard classique avec PSK dérivé par KEM+HKDF ; adversaire quantique modélisé par des compromis, pas en calcul.
- Pertinence : PSK, TR ; HYP-09, HYP-17 ; contre-référence directe à S20 (corrige son analyse symbolique).

## D. Composition d'un échange de clé, hybridation, confidentialité persistante

### S35 — Brzuska, Fischlin, Warinschi, Williams, « Composability of Bellare-Rogaway Key Exchange Protocols » — consultée (partielle)
- ACM CCS 2011, pp. 51-62. Modèle : computationnel, jeux (pas de simulation), classique. Résumé : un échange de clé sûr au sens BR se compose avec des protocoles exigeant des clés symétriques, « it should be possible to determine which sessions derive equal keys given only the publicly available information ».
- Établi (repères lus) : **Théorème 1** : si `ke` est BR-sûr pour une distribution D, avec algorithme de correspondance de sessions efficace, et si le protocole consommateur est sûr pour des clés de distribution D, alors la composition est sûre (borne avec facteurs polynomiaux en identités et sessions) ; **Corollaire 1** pour jeux « single session reducible » ; modèle avec confidentialité persistante.
- Non établi : adversaire quantique ; consommateur qui utilise la clé *à l'intérieur* de sa propre négociation de clé (cas du PSK dans le handshake).
- Pertinence : composition PSK → WireGuard ; HYP-09, CLE-02. Complété par S36, S37.

### S36 — Brzuska, Fischlin, Smart, Warinschi, Williams, « Less is More » — résumé seulement
- ePrint 2012/242 (venue non vérifiée par le document). Établi (résumé) : notion plus faible, composable, pour les protocoles dont les clés dérivées sont utilisées dans l'échange (« the derived keys are used within the key exchange step, violating the common key indistinguishability requirement »). Repère: non vérifié.
- Pertinence : parallèle avec S17 (clé utilisée dans le handshake WireGuard). HYP-09.

### S37 — Brzuska, Cremers, Jacobsen, Stebila, Warinschi, « Falsifiability, Composability, and Comparability of Game-based Security Models for Key Exchange » — résumé seulement
- ePrint 2024/1215 (prépublication). Établi (résumé) : un modèle à plusieurs requêtes Test se compose de façon serrée avec des protocoles à clés symétriques, un modèle à une requête Test exige un argument hybride avec perte. Repère: non vérifié. Pertinence : isolation entre transactions, CLE-02.

### S38 — Canetti, Krawczyk, « Analysis of Key-Exchange Protocols and Their Use for Building Secure Channels » — résumé seulement
- ePrint 2001/040 ; EUROCRYPT 2001, LNCS 2045. Établi (résumé) : une définition de sécurité d'échange de clé qui se compose avec chiffrement et authentification symétriques pour former des canaux sûrs ; preuves modulaires du modèle à liens authentifiés. Repère: non vérifié. Pertinence : fondement de la composition, HYP-08.

### S39 — Dowling, Fischlin, Günther, Stebila, « A Cryptographic Analysis of the TLS 1.3 Handshake Protocol » — résumé seulement
- ePrint 2020/1044 ; J. Cryptology 34 (2021), doi:10.1007/s00145-021-09384-1. Modèle : multi-stage, computationnel classique. Établi (résumé) : modes handshake complet et PSK/(EC)DHE ; chaque clé de session est étiquetée (authentification, confidentialité persistante, rejeu). Repère: non vérifié. Pertinence : modèle de référence d'un échange où un PSK entre dans la chaîne de clés ; CLE-02.

### S33 — Bindel, Brendel, Fischlin, Goncalves, Stebila, « Hybrid KEMs and Authenticated Key Exchange » — résumé seulement
- ePrint 2018/903 ; PQCrypto 2019, doi:10.1007/978-3-030-25510-7_12. Établi (résumé) : sécurité contre des « adversaries who may become quantum in the future or are quantum in the present » ; notions de KEM distinguant les scénarios quantiques ; combineurs de KEM ; échange de clé hybride prouvé. Repère: non vérifié.
- Pertinence : **formulation formelle la plus proche de HNDL** (puissance quantique variant dans le temps) ; HYP-17.

### S34 — Dowling, Brandt Hansen, Paterson, « Many a Mickle Makes a Muckle » — résumé seulement
- ePrint 2020/099 ; PQCrypto 2020. Modèle : HAKE, extension de Bellare–Rogaway (sécurité persistante, post-compromission, compromis fins). Établi (résumé) : cadre pour échanges hybrides combinant sources PQ, classiques et QKD. Repère: non vérifié. Pertinence : HYP-17, CLE-02.

### S40 — Hashimoto, Katsumata, Wiggers, « Bundled Authenticated Key Exchange » (USENIX Security 2025) — consultée (partielle)
- ePrint 2025/040. Modèle : jeux, concret. Définit un adversaire « harvest-now-decrypt-later » à deux phases : A1 toujours classique, A2 quantique (légende Tab. 3), au sein du modèle BAKE pour le handshake de Signal (X3DH, PQXDH, RingXKEM). **Théorème 2** : PQXDH est indistinguable en clé contre un adversaire HNDL pour le prédicat safe_PQXDH ; **Théorème 1** : sûreté de correspondance contre HNDL. §1 (contributions) : classification classique / HNDL / quantique.
- Non établi : WireGuard, PSK symétrique, HKDF ; transposition du modèle à deux phases non faite.
- Pertinence : définition de HNDL (TC, PSK) ; HYP-17.

### S41 — Mosca, Stebila, Ustaoglu, « QKD in the Classical Authenticated Key Exchange Framework » — consultée (partielle)
- arXiv:1206.6150v1 (juin 2012) ; PQCrypto 2013 (venue non vérifiée par le document). Établi (repères lus) : **Définition 3** sécurité immédiate (adversaire actif éventuellement borné) ; **Définition 4** sécurité à long terme : adversaire borné pendant l'exécution, **non borné** ensuite ; Théorèmes 1 et 2 (BB84 avec authentification calculatoire). Adapte la notion de long terme de Müller-Quade–Unruh.
- Non établi : tout protocole à base de KEM. Inférence du producteur (non sourcée) : l'adversaire non borné après l'exécution rend la notion plus forte que HNDL, donc inatteignable pour une clé protégée seulement par une hypothèse calculatoire.
- Pertinence : notion de long terme ; HYP-17.

## E. Authentification et modèles symboliques de Noise

### S02 — FIPS 204 (NIST, 13 août 2024) — consultée
- doi:10.6028/NIST.FIPS.204. §3.1 « ML-DSA is designed to be strongly existentially unforgeable under chosen message attack (SUF-CMA) » ; §1 (avant 1.2) « ML-DSA is believed to be strongly unforgeable », y compris face à un ordinateur quantique ; Table 2 : ML-DSA-87, clé privée 4896, clé publique 2592, signature 4627 octets ; catégorie 5 (section des jeux de paramètres, numéro non vérifié) ; variante hedged (§3.4). Norme : aucune preuve.
- Non établi : réduction de sécurité (QROM ou autre) non lue ; aucune source de preuve pour ML-DSA n'a été recherchée au-delà de la norme.
- Pertinence : authentification de l'échange ; HYP-02.

### S42 — Kobeissi, Nicolas, Bhargavan, « Noise Explorer » — résumé seulement
- ePrint 2018/766 ; IEEE EuroS&P 2019. Modèle : symbolique, ProVerif, motifs Noise arbitraires. Établi (résumé) : génération automatique de modèles et vérification de propriétés pour des motifs Noise. Repères et couverture d'IKpsk2: non vérifiés. Pertinence : HYP-09.

### S43 — Girol et al., « A Spectral Analysis of Noise » (USENIX Security 2020) — non consultée
- Identité relevée dans un résultat de recherche ; à lire pour les modèles de menace par motif Noise (dont PSK).

### S44 — Dowling, Rösler, Schwenk (généralisation d'ACCE appliquée à 8 des 15 motifs Noise fondamentaux) — non consultée
- Décrite dans S20 §I.B, qui précise que le motif IK de WireGuard n'est pas parmi les 8 ; IKpsk2 n'est pas non plus un motif fondamental. Titre et identifiant à confirmer.

### S45 — Hövelmanns, Kiltz, Schäge, Unruh, « Generic AKE in the QROM » (ePrint 2018/928) — non consultée
- Citée dans S20 (réf. [31]) comme construction d'AKE générique en QROM. À lire si une preuve d'AKE post-quantique est requise pour l'authentification ML-DSA/KEM.

## Sources recherchées et non retrouvées

- Preuve ou propriété de HMAC comme *engagement* (hiding/binding avec clé de faible ou forte entropie) : S47 introuvable ; S07, S08, S09, S10, S12 ne traitent que MAC/PRF à clé uniforme secrète. Recherche : « HMAC as commitment hiding binding key commitment … Farshim Orlandi Rosie ».
- HKDF (extracteur, extract-then-expand) face à un adversaire quantique : seule S13 (HMAC/NMAC en QROM, résumé). Recherche : « HKDF HMAC security against quantum adversaries quantum random oracle extractor ».
- Définition formelle unique de « harvest now, decrypt later » : aucune définition canonique ; candidates S33, S40, S41.
- Version IEEE de S20 et de S19 : non consultées ; copies auteurs ou thèse lues à la place.
- Papier ePrint complet pour S06, S17, S21, S30, S31, S12, S24 à S29, S32 à S34, S36 à S39, S42 : PDF refusés (HTTP 403), résumés lus seulement.
- ML-DSA : preuve EUF-CMA/SUF-CMA en QROM non recherchée au-delà de FIPS 204.

## Tensions avec les hypothèses du contrat

Rapportées telles quelles, sans arbitrage.

- **T1 (S01 §3.2/§3.3 vs HYP-03).** FIPS 203 écrit « believed to satisfy … IND-CCA2 » (§3.2) puis « is an IND-CCA2-secure KEM » (§3.3), et avertit qu'un KEM combiné « might not meet IND-CCA2 security » (§3.3). Le contrat suppose que ML-KEM protège le secret partagé (HYP-03) et dérive ensuite par HKDF avec contexte : la combinaison KEM → KDF → PSK n'est pas couverte par l'énoncé de la norme.
- **T2 (S05 §3.4 vs §10.1 du contrat).** Le contrat compose le sel d'extraction de `C || T || N_O || N_H` (nonces des deux parties). RFC 5869 §3.4 exige des sels indépendants de l'IKM et non « chosen or manipulated by an attacker », et cite comme cas acceptable des nonces *authentifiés* comme venant des parties légitimes (exemple IKE). Dans le contrat, les nonces sont portés par des messages signés (HYP-02) ; le cas d'un pair admis malveillant qui choisit `N_O` n'est pas traité par S05. S12 indique que la propriété « swap » (secret en position de message) dépend d'une condition de faisabilité sur l'ensemble des secrets (résumé seulement).
- **T3 (S17 résumé, S36 vs HYP-09).** Le contrat traite le handshake WireGuard comme boîte noire utilisant « les clés et le PSK effectivement sélectionnés » (HYP-09). S17 relève que l'échange de clé de WireGuard n'est pas modulairement prouvable en indistinguishabilité de clé, car la clé de session sert déjà dans le premier message chiffré ; S17 contourne en ajoutant un message. La composition PSK → handshake WireGuard n'entre donc pas dans le cadre de S35 sans argument supplémentaire.
- **T4 (S31 résumé, S30 résumé vs §10.2 du contrat).** Le contrat omet le ciphertext de `info` parce qu'il est « déjà lié au secret ML-KEM et à la signature de la réponse ». S31 rapporte que ML-KEM est LEAK-BIND-K-CT et LEAK-BIND-K-PK (clés honnêtes, divulguées) mais n'est ni MAL-BIND-K-CT ni MAL-BIND-K-PK (clés manipulées). Le contrat reste à situer : la clé ML-KEM est produite par Orion, pair admis éventuellement malveillant. Repères: non vérifiés (résumés).
- **T5 (S15 §5.2, S20 §I vs contrat).** Les sources présentent le PSK de WireGuard comme un secret pré-partagé hors bande (« long forgotten »). Les modèles lus (S16, S18, S20) fixent un Q par paire pour tout le jeu ; le contrat installe un PSK *neuf par transaction* dans l'emplacement WireGuard. Aucune source lue ne prouve ce cas (voir NOTIONS.md, G3 et G4). S22 le pratique (renouvellement toutes les deux minutes) sans preuve computationnelle annoncée comme achevée.
- **T6 (S23 §2 vs revendication de protection du premier handshake).** S23 note que la solution « KEM dans le tunnel déjà monté » ne protège que contre un adversaire passif, le handshake restant vulnérable à un adversaire actif capable de casser les DH. Cette observation vise une autre architecture que le PSK, mais elle montre que « protéger contre un adversaire qui n'enregistre que » et « protéger contre un adversaire quantique actif futur » sont des revendications distinctes ; le catalogue (HYP-17) ne retient que la première.
