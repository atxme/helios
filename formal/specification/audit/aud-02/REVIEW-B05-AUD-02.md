---
task: AUD-02
batch: B05
review_of: formal/specification/audit/aud-02/ (commit producteur c54b9776)
baseline: fced071d8946c6a9c04ce050b06a9d36b11aafc3 (ADR 1111 lignes, contrat 3145 lignes, inchangés)
reviewer: relecteur indépendant (Claude Sonnet 5.5), distinct du producteur
verdict: accepté sous corrections listées (5 bloquants à lever avant tout usage aval des statuts du corps v4)
---

# Revue indépendante de AUD-02 / B05 : amendements de l'ADR-005 et contrat v5

Tout numéro de ligne ci-dessous est lu à la baseline. « ADR » = `docs/adr/ADR-005-NEGOCIATION-DE-CLE.md`, « contrat » = `docs/specification/NEGOCIATION-DE-CLE-V5.md`. Aucun arbitrage entre ADR et contrat n'est fait.

## 1. Méthode et graines

- ADR l.748-1111 lu en entier avant la matrice (relevé personnel des décisions), puis comparé aux 95 entrées `A-AM…`. Contrat lu aux lignes de chaque V-xx, de §4.5, §6.1, §7.4-7.6, §10, §11, §12.3-12.5, §14, §19, §20.0, §21, §17.3, plus les clauses d'index citées par chaque entrée échantillonnée.
- Corps v4 : les 51 `in-force` et les 40 `superseded` relus un par un (ADR aux lignes de l'entrée, `basis` contre l'amendement). `unclear` : 25 tirées (graine 20261208, `random.sample` sur les 53 dans l'ordre du fichier) : A-V4-14, -15, -16, -19, -20, -24, -38, -40, -48, -65, -70, -77, -92, -105, -106, -107, -117, -119, -121, -122, -125, -126, -134, -138, -142.
- `same`/`refined` : le producteur a relu 40 entrées (graine 6031, liste au §12 de AUD-02.md) ; l'artefact les distingue, donc 45 entrées tirées dans les 135 restantes (graine 20261208) : 20 `A-AM…` (AM1-05, -13, -14, -17, -23, -26, -29, -34, -39, -43, -53, -56, -63, -67 ; AM2-07, -09, -11, -13 ; AM3-02, -03) et 25 `A-V4…` (02, 04, 05, 10, 11, 23, 28, 34, 38, 58, 67, 69, 77, 84, 88, 90, 100, 102, 103, 107, 115, 119, 120, 121, 140). `contract_beyond_adr` : 10 sur 28 (graine 20261208) : B-02, -04, -06, -11, -12, -15, -17, -18, -22, -26.
- Chaque ligne de l'ADR et du contrat a été relue dans le texte, pas dans le `summary`.

## 2. Script `check_decisions.py`

Reproduit à `c54b9776` : sortie identique au §11 de AUD-02.md (`errors: 0`, code 0 ; 146/70/18/7 ; `in-force` 143, `superseded` 41, `historical` 2, `unclear` 55 ; `same` 129, `refined` 41, `diverges` 14, `absent` 14, `n/a` 43). Lu en entier (87 lignes).

Altérations sur copie (cwd jetable, `GIT_DIR` du worktree) :
1. `A-V4-27` passé `in-force` à `superseded` (`superseded_by: A-AM1-42`, `relation: n/a`, champs cohérents) : **0 erreur, non détecté**.
2. `contract` de `A-V4-02` remplacé par deux ids existants sans rapport (C-04.5-05, C-15.2-24) : **0 erreur, non détecté**.
3. Citation de `A-V4-02` altérée (« TCP » pour « UDP ») : **1 erreur, détecté**.

Ce que le script prouve : forme des champs, vocabulaires, ordre et numérotation, citations littérales dans la plage de lignes ADR, existence des ids de clauses et bornes des lignes du contrat, cohérence interne statut/relation/`superseded_by`, couverture brute des lignes d'amendement (plages non couvertes inférieures à 15 lignes). Ce qu'il ne prouve pas : qu'un statut est juste, que `basis` dit ce que l'entrée prétend, que la clause citée porte la disposition, que `same` est identique, l'exhaustivité des décisions, les 28 `contract_beyond_adr` (clés et ids seulement). Les deux erreurs graves possibles de ce lot (statut faux, clause sans rapport) passent le script.

## 3. Amendements (95 entrées) : relevé personnel puis comparaison

Relevé personnel : AM1 §1 (QUIC fermé après commit ; fin keep-alive 10 s, 35 s ; vivacité sur WireGuard ; retrait explicite ; PSK statique à la configuration ; seuils 150 s et 300 s ; keep-alive exigé ; 35 s vers 5 min ; 128 plafond de négociations), §2 (challenge 32 octets, usage unique, non signé ; cache 4096 secondaire ; horodatage secondaire), §3 (ML-DSA-87, périmètre ADR-002, v2/-v2/4896/4627), §4 (clés nées chez le client, invitation, preuve X25519, ancre épinglée, signature JCS), §5 (7 décisions), §6 (7 survivants + deux phrases `classic`), §7 (11 limites) ; AM2 (7 puces de Décision, 6 paragraphes de Conséquences, route de confiance) ; AM3 (6 paragraphes).

- **Omissions : aucune.** Les 7 décisions du §5 et les 11 limites du §7 ont chacune une entrée. Lignes non couvertes (raisonnement, titres) vérifiées : aucune décision.
- **Fusions** : AM1-21 (version 2, domaine `-v2`, 4896, 4627) et AM1-38/39 (l.919-920 scindées correctement) acceptables. Résumés fidèles dans les 95 : aucun écart de valeur. Citations portant la décision : oui.
- **A-AM1-38 `superseded` par A-AM3-02** : juste (90 % à 21 h 36, l.919-920, contre 80 % l.1094-1096 ; contrat C-12.3-10 date le passage de 90 à 80 % du 2026-10-09). L'amendement ne dit pas qu'il remplace l.920 : `basis` doit citer aussi la règle l.12-13 (« le plus récent fait foi »), seulement dans la `note`. Mineur.
- **A-AM1-61 et A-AM1-49 `unclear`** : AM1-61 (l.979-981 « seul essai bloquant [...] précède l'écriture du chemin ») est recouvert par AM3-07 (l.1108-1110 : V1 « reste à faire sur cible » alors que le chemin de renouvellement est déjà décidé) ; le producteur applique la règle de récence à AM1-38 mais pas à AM1-61 : traitement incohérent (à corriger).
- **« Ce que l'amendement ne change pas » (l.951-965), mot à mot** : liste l.953-959 = (1) le second port UDP et son rôle, (2) les deux modes v5 choisis par le client et jamais substitués, (3) l'ancre d'authentification applicative superposée à TLS, (4) ML-KEM-1024 et HKDF-SHA-512 avec leur justification de paramètres, (5) le rejet de KMAC, (6) la pose gateway avant annonce, (7) le plancher anti-downgrade monotone des deux côtés, (8) le sérialiseur par pair, (9) la validation d'adresse QUIC et les limites de source, (10) les 1200 octets de datagramme et la découverte de MTU désactivée ; introduite par « tels que décrits dans le corps de l'ADR ». AM1-50 à -57 la reprennent fidèlement. **Point que le producteur n'exploite pas de façon constante** : l.953-954 reprend presque mot pour mot le titre du §1 du corps (l.131 « Trois modes, choisis par le client, jamais substitués »).

## 4. Corps v4 (146 entrées)

Règle déclarée par l'ADR, l.9-13 : « Le corps de cet ADR décrit le protocole **v4**, conservé comme historique. Le code sert aujourd'hui une v5 partielle. Les amendements en fin de document renversent plusieurs décisions du corps ; le plus récent fait foi en cas de contradiction. » Elle dit « historique », pas « caduc » ; elle ordonne les parties de l'ADR entre elles, pas l'ADR et le contrat.

### 4.1 Les 51 `in-force`
- **27 confirmés** par une ligne explicite (A-V4-01, 02, 05, 09, 12, 13, 23, 28, 29, 32, 50, 51, 53, 62, 67, 81, 84, 85, 87, 90, 109, 113, 118, 120, 129, 143, 144).
- **14 confirmés au niveau du sujet nommé, pas du détail** (03, 42, 49, 52, 54, 56, 58, 88, 102, 103, 110, 114, 130, 131) : valeurs 51821/51820, 8 par minute, 30 s, « nomme l'horloge », tableau de persistance ; acceptable seulement par la lecture « tels que décrits » ; à annoter `basis_scope`.
- **9 où la `basis` ne porte pas la disposition** (à passer `unclear` ou scinder) : A-V4-04 (port absent : la basis l.932-934 vise la suppression du bloc), 08 (« TLS 1.3 », « chiffrement du parseur » : l.1099-1100 ne dit que mTLS), 34 (« créées ensemble », moitiés privées ; porte aussi ML-DSA-65, remplacé l.841), 36 (liaison clé de signature/clé WireGuard, empreinte déclarée), 44 (refus de toute autre version : l.999-1002 parle de double pile), 46 (déroulé ML-KEM : l.955-956 confirme l'algorithme et sa justification), 64 (250 ms, 45 s, « plus récent que la pose » : remplacé par AM1-29 et le contrat), 108 (ancien slot, transaction : l.991-992 ne parle que des PSK), 127 (liste ordonnée de 8 étapes dont ALPN, 64 Kio, cache borné : l.958 en nomme 3 ; le contrat insère la résolution d'empreinte avant l'ALPN).
- **1 incohérent** : A-V4-27 (`in-force`) face à A-V4-30 (`unclear`), même §1, même mécanisme (empreinte, l.136 et l.143).

### 4.2 Les 40 `superseded`
- **29 remplacés correctement** par l'amendement cité.
- **Faux ou non fondés** : A-V4-63 (l.342-345, huit contrôles d'Orion dont nom, clé, signature, transaction, mode ; seul « auto-signé » est remplacé par l.937-938 ; le statut efface le reste) ; A-V4-95 (règle de correspondance par clés et non par nom à l'import : AM1-23 ne la remplace pas, le contrat la reprend C-15.2-87/88 ; la note le dit mais le statut reste `superseded`) ; A-V4-98 (amorçage SSH, `peer add` : aucune phrase d'amendement ne le vise ; déduit).
- **Remplacement partiel sans scission** : annoté en `note` seulement pour 26, 35, 39, 47, 83, 111 ; **non annoté** pour 33 (la PKI superposée à TLS survit, l.955) et 132 (« deux redirections UDP, une CA hors gateway » ne sont pas visés).

### 4.3 Les 53 `unclear` : échantillon de 25
Aucune phrase d'amendement ni du contrat ne confirme ou renverse en bloc. Cas à reprendre : **A-V4-117** (confusion de pair : l.913-915 « Clés WireGuard [...] entrent [...] dans le HKDF » le confirme en substance) ; **A-V4-38** (domaines par famille : l.858 `-v2`, l.1055-1056 « nouveau domaine de signature » les présupposent) ; **A-V4-107/-92** (« scellée à l'import » : l.863-864 nomme DPAPI comme trait du modèle « abandonné » l.868 ; la `basis` « sans nommer DPAPI » est **fausse**, de même la ligne 7 du tableau §3 d'AUD-02.md) ; **A-V4-126** (l.624-625 : « Levé par F7 le 21 novembre 2026 », annotation du corps) ; **A-V4-48** (voir W-01). Les 20 autres restent `unclear` à bon droit.
Avis sur la règle à retenir pour l'aval (sans arbitrer) : (R1) entre parties de l'ADR, l.12-13 ; (R2) une disposition v4 n'a une portée v5 d'ADR que si l.953-959 la nomme ou si un amendement la reprend, et seulement pour le sujet nommé ; (R3) `unclear` signifie « ni confirmée ni renversée par l'ADR » : aucune exigence n'en est tirée, le contrat reste la seule source de valeur filaire, l'écart éventuel est porté `ouverte` ; (R4) le classement en bloc est la bonne lecture par défaut, mais pas la promotion en `in-force` d'un détail sur la foi de « tels que décrits » ; un champ `basis_scope` (sujet / détail) évite l'incohérence A-V4-27/-30.

### 4.4 Tableau « neuf sous-sections » (AUD-02.md §3)
Lignes 1, 2, 3, 4, 6, 8, 9 exactes aux plages d'ids et d'amendements. **Ligne 5** : « Renversé en bloc » faux : A-V4-77 est `unclear`, A-V4-81 `in-force`. **Ligne 7** : « DPAPI [...] non mentionnés » faux (l.864). Ligne 1 : « empreinte non traitée (V-01) » alors que A-V4-27 est `in-force` (cf. 4.1).

## 5. Divergences V-01 à V-10

| Id | Verdict | Lignes relues (ADR / contrat) | Citation | Correction attendue |
| --- | --- | --- | --- | --- |
| V-01 | **confirmée, à resserrer** (statuts incohérents) | ADR 131-144, 326, 334-337, 953-954, 754-755 / 262, 976, 1384-1419, 2280 | ADR l.143 « seule l'**empreinte** du PSK circule » ; contrat l.1386 « La v4 envoyait `SHA-256(static_psk)` », l.1393 « La v5 remplace l'empreinte par un engagement » | Écart réel corps §1 / contrat. Mais la disposition v4 n'est pas « historique » sans réserve : l.953-954 reprend le titre du §1 ; l.754-755 dit que la plupart des 20 constats n'engagent pas l'ADR. Aligner A-V4-27 et -30 (même statut, deux lectures consignées, V-01 `ouverte`). |
| V-02 | **à resserrer** | ADR 605-625 / 425-442, 2709-2727, 231 | ADR « Levé par F7 le 21 novembre 2026 » ; contrat l.2724 « Il ne tunnelle pas le DNS du client » | Les objets ne sont pas démontrés identiques : l.2724 énumère ce que le protocole ne revendique pas ; l.624-625 date une limite produit levée ailleurs (ADR-001, non lu), postérieure à la note du contrat (l.231). Passer en « divergence apparente, objet à vérifier dans ADR-001 ». |
| V-03 | **nature à requalifier** | ADR 709-713, 944-948 / 3106-3111 | ADR l.946-948 « ne doit être présenté comme déjà implémenté » ; contrat l.3106 « est implémenté » | Tension interne à l'ADR (AM1 du 6 août contre le corps l.709-713, ajouté après le 8 octobre) ; le contrat suit le corps. C'est un état d'avancement daté, pas une décision : le sortir des divergences de comportement. |
| V-04 | **à resserrer** | ADR 976-982, 1108-1110 / 98-108, 2818-2836 | ADR l.979-981 « seul essai bloquant [...] précède l'écriture » ; contrat l.2828 « Essai bloquant levé par décision du 2026-10-09 » | Le contrat est daté du même jour qu'AM3 et s'y aligne (l.1108 « reste à faire sur cible »). Divergence réelle entre AM1 et AM3 ; annoter A-AM1-61 comme recouvert pour « bloquant/précède » ; la reconnexion §12.3 est identique. |
| V-05 | **à resserrer** | ADR 258-263, 322-334 / 2247-2266 | ADR l.330-332 « la fenêtre d'horloge, la signature, le plancher et le cache » ; contrat « dans cet ordre » (rang 2 horodatage, 6 plancher, 9 signature) | Rangs du contrat exacts. L'ADR énumère sans dire que c'est un ordre ; différence nette seulement sur plancher/signature. Relation `diverges` à ramener à `refined` avec la réserve. |
| V-06 | **fausse comme divergence** | ADR 778-780, 792-796, 922-923, 991-993 / 2062-2170 | contrat l.2166 « Le déclencheur exige un **reçu de commit `ml_kem`** » | 150 s et 300 s identiques. L'ADR borne déjà le retrait au PSK négocié (l.778-780, 922-923) ; le contrat ajoute condition de mode, trois tentatives, 11 s : raffinement. `relation` : `refined`, V-06 retiré ou rétrogradé. |
| V-07 | **nature à requalifier** | ADR 350-367, 994-998 / 1509-1517, 1580-1582, 1688-1700 | contrat l.1511 « La v4 tenait deux sémantiques à la fois » ; ADR l.995 « La perte du commit est tolérée » | Le contrat nomme lui-même la sémantique v4 ; l.994-998 (en vigueur) s'accorde avec le contrat. L'écart oppose deux dispositions v4 `unclear` à un contrat qui les dit remplacées : disposition v4 non reprise, pas divergence ADR en vigueur / contrat. |
| V-08 | **nature à requalifier** | ADR 496, 579, 863-869 / 119-156 | contrat l.145-146 « le profil n'en porte pas » | Le passage du contrat est un « choix d'implémentation » (l.131, branche non fusionnée) ; l.496 est dans le §7 que l.868 abandonne. Pas une divergence de spécification. |
| V-09 | **nature à requalifier** | ADR 102, 351-354, 995 / 1204, 1693-1700 | ADR l.995 « Un accusé applicatif » ; contrat l.1204 « l'accusé final » | Note de terminologie (deux objets sous « ACK »), pas une divergence de valeur. |
| V-10 | **confirmée** (mineur) | ADR 754-758, 887-890 / 249-279 | ADR « Quatre décisions initiales » ; contrat l.277 « Trois de ces changements renversent » | Un seul objet d'écart : l'enrôlement, que le contrat range l.269 (n° 14) sans le compter. À dire ainsi, au lieu de « sans effet ». |

Citations de l'artefact vérifiées littéralement pour V-01, -05, -06, -07, -10 (aucune fausse).

## 6. Divergences manquées (W)

- **W-01 (sécurité, dérivation du PSK ; bloquant)** : ADR l.213-214 et l.219-220 : `info` contient `len(clé WG client) ‖ clé WG client ‖ len(clé WG gateway) ‖ clé WG gateway`, « préfixées de leur longueur ». Contrat l.1475-1476 : `K_O:32 || K_H:32`, sans préfixe ; l.1481 ne préfixe que les champs de longueur variable (`SN`). AM1 l.913-915 (« forme binaire de 32 octets ») tranche dans le sens du contrat. A-V4-47 (`superseded`, note sur le seul sel et `SN`) et A-V4-48 (`unclear`, « refined », note sans cet écart) ne le relèvent pas ; la sortie HKDF diffère octet pour octet.
- W-02 (à corriger) : A-AM1-48 `absent` regroupe deux énoncés ; la CA TLS cliente « active ou suivante » a un porteur (contrat l.477-478, 514-516), seule la double signature de rotation de `CA-PQ` est absente (l.2592-2593 ne parle que d'une transition signée par la CA déjà épinglée).
- W-03 (mineur) : A-AM1-14/-16 « toutes les signatures » : le contrat l.921-923 les énumère (requête, réponse, confirmation, commit) et exclut le `release` (AM2 l.1053-1054 le dit aussi) : cohérent, aucune divergence.
- Thèmes comparés sans écart de valeur ni de condition : fermeture de QUIC (Orion ferme, contrat l.1745 ; la gateway ferme aussi, l.1599, sans conflit), vivacité (10 s, 150 s, 300 s, 180 s : l.2060-2096), anti-rejeu (32 octets, usage unique, consommation atomique l.917-920, cache 4096, ±30 s), ML-DSA-87 (4896, 4627 : l.615-617), libération (POST, 2 s, 204 uniforme, no-op `preparing` : l.1075-1143), renouvellement (80 % = 19 h 12 ou 80 Gio, VIP, firewall `wg_iface`, pas de repli : l.1157-1182, 1878-1881), plancher (l.2348-2373), enrôlement (invitation, preuve X25519, ancre : l.2405-2600). Écarts de détail déjà notés par le producteur (`/32` contre `/32` ou `/128`, port 8080) : internes au contrat, hors ADR.
- Limite : je n'ai pas relu tout le contrat ; l'absence d'autre W n'est établie que pour ces lignes.

## 7. `relation`

- **14 `diverges`** : 5 confirmées (A-V4-27, -30, -59, -61 pour V-01 ; A-AM1-02 pour V-10) ; 1 fausse (A-AM1-09, V-06) ; 5 à requalifier (A-V4-65, -68 pour V-07 ; A-V4-93, -106 pour V-08 ; A-AM1-49 pour V-03) ; 3 à resserrer (A-V4-60 pour V-05 ; A-V4-126 pour V-02 ; A-AM1-61 pour V-04).
- **14 `absent`** : motifs recherchés dans le contrat entier (`BLAKE2`, `KMAC`, `var/lib`, `compromission`, `analyse de trafic`, `route interne`, `extension QUIC`, `écran`, `orion-core`, `5 secondes`, `key_negotiation_port`, `listener`, `fraîcheur`, `ancienne CA`) puis lecture : 13 confirmés (A-V4-17, 20, 22, 25, 52, 53, 104, 123, 125, 133, 134 ; A-AM1-70 ; A-AM2-18) ; **A-AM1-48** partiellement faux (W-02). Note : A-V4-20 : `key_negotiation_port` apparaît aux l.345 et 361, mais pas sa condition d'activation.
- **45 `same`/`refined` tirées** : erreurs franches 5 (A-V4-04 et -23 : clauses citées traitent la suppression du bloc, pas « port fermé/absent » ; A-V4-77 : C-12.3-42 et C-14-15 ne portent pas « le prochain `connect` repasse par la négociation » ; A-V4-121 : `same` alors que sa note dit que l'« entropie applicative » est absente du contrat ; A-V4-69 : `same` à « deux secondes » alors que le contrat dit lui-même l.2159-2162 que ce n'est plus deux secondes mais onze) ; imprécisions 4 (A-V4-05 « ni clé privée » non porté ; A-V4-34 et -102 : clauses CA-PQ seulement, pas CA-TLS ; A-AM2-09 : le contrat ajoute « et de la fermeture de sa connexion QUIC », l.1119-1121). Les 20 entrées `A-AM…` tirées : aucune erreur franche.
- **10 `contract_beyond_adr`** : les clauses citées disent bien ce qui est annoncé (B-02, -06, -12, -15, -18, -22 : ADR muet confirmé). B-04 et B-11 : l'ADR n'est pas muet (corps l.143, 326 ; l.994-998), le champ `adr` le dit ; B-17 et B-26 : l'ADR dit déjà « retire le slot à 100 % » (l.1095-1096) et « contrôles FIPS 203 » (l.915-916) : présentés comme ajouts, c'est du détail. Les clauses supplémentaires de B-17 et B-26 (horloge monotone/murale ; membres JSON dupliqués) non relues faute de place dans l'extrait : non vérifié.

## 8. §8 (Limites connues) et §9 (modèle de menace)

- **8 lignes de §8 vérifiées** (limites v4 et AM1) : A-V4-135 (l.685-689 ↔ contrat l.2692-2707 : ok), A-V4-136 (l.691-695 ↔ l.2675 « progression du handshake vérifiée sur le backend gateway » : ok), A-V4-137 (l.696-699 ↔ §12.5 l.2132-2156 : ok), A-V4-138 (DPAPI/WSL2 : le contrat l.3113-3116 ne reprend pas `UnsupportedPlatform`, noté « subsiste » sans réserve : à nuancer), A-AM1-58 (l.968 ↔ l.3026 : ok), A-AM1-64 (l.991 ↔ l.3073-3079 : ok), A-AM1-67 (l.1003 ↔ l.3088-3093 : ok), A-AM1-70 (« non trouvé dans §21 » : confirmé).
- **8 lignes de §9 vérifiées** : récolte passive (l.2657), substitution de `kpub` (l.2658-2659), confusion de pair (l.2660 : « clés WireGuard des deux bouts dans la requête, la réponse et le HKDF »), rejeu différé (ADR l.593-594 remplacée par l.2661 et l.2696-2697 : ok), slot pour pair disparu (ADR l.598 ↔ l.2678 : ok), pose partielle (l.2674), downgrade (l.2683), vol du blob (l.2684 : « DPAPI lié au compte », sans l'entropie : A-V4-121 `same` à corriger). Côté « n'arrête pas » : botnet (l.2711), révocation (l.2721-2722), poste compromis (l.2723), analyse de trafic (absente, confirmé), DNS (V-02). Aucun écart nouveau.

## 9. Constats classés

**Bloquants (5)**
1. A-V4-27 `in-force` / A-V4-30 `unclear` pour le même mécanisme (empreinte, §1 ; l.953-954 reprend le titre du §1) : statuts incohérents sur un mécanisme de sécurité, V-01 mal posée.
2. W-01 : divergence manquée sur `info` HKDF (préfixes de longueur des clés WireGuard, ADR l.213-214, contrat l.1475-1476) ; A-V4-47/-48 muets.
3. A-V4-63 `superseded` en bloc alors que seul « auto-signé » est remplacé (contrôles d'Orion sur la réponse conservés).
4. A-V4-95 `superseded` à tort pour la règle de correspondance par clés (reprise par le contrat) ; A-V4-98 `superseded` déduit sans phrase d'amendement.
5. A-V4-127 `in-force` sur huit étapes dont la `basis` (l.958) n'en confirme que trois.

**À corriger (13)** : (1) 8 entrées `in-force` sans basis suffisante : A-V4-04, 08, 34, 36, 44, 46, 64, 108 ; (2) 14 `in-force` de détail à annoter `basis_scope` (liste 4.1) ; (3) A-AM1-09 : `diverges` à ramener à `refined` (V-06) ; (4) A-AM1-48 à scinder (W-02) ; (5) A-AM1-61 à traiter comme A-AM1-38 (récence, AM3-07) ; (6) `basis` « sans nommer DPAPI » fausse (A-V4-92, -107) et ligne 7 du §3 ; (7) A-V4-33 et -132 remplacés en partie sans annotation ; (8) A-V4-107 et -38, -117 : confirmation ou remplacement partiel manqué ; (9) `relation` : A-V4-04, 23, 69, 77, 121 ; (10) A-V4-126 / V-02 à requalifier ; (11) V-03, V-04, V-05, V-07, V-08, V-09 à requalifier (tableau §5) ; (12) §3 ligne 5 « en bloc » ; (13) A-AM1-02 : la note « voulus par l'ADR lui-même » dépasse l.754-755 (« n'engagent pas cet ADR »).

**Mineurs (6)** : A-AM1-38 : citer l.12-13 en `basis` ; A-V4-05, -34, -102, A-AM2-09 : imprécisions `same` ; V-10 : formuler le seul écart (enrôlement) ; le frontmatter d'AUD-02.md garde `verdict: ouverte` (normal, à conserver) ; l'en-tête de l'ADR l.2-3 ne cite que deux amendements (6 et 8 août) alors qu'un troisième existe (l.4-7 le lie) : à signaler, pas à corriger ici.

## 10. Taux d'erreur par catégorie

| Catégorie | Examinées | Erreurs franches | Imprécis |
| --- | --- | --- | --- |
| Décisions d'amendement (95) | 95 | 0 omission, 0 résumé infidèle, 0 statut faux (AM1-38 juste, AM1-61 incohérent) | 2 |
| `in-force` corps v4 | 51 | 10 (19,6 %) | 14 |
| `superseded` corps v4 | 40 | 3 (7,5 %) | 8 annotés, 2 non annotés |
| `unclear` (échantillon) | 25 | 0 reclassement en bloc ; 3 à reprendre | 2 |
| `same`/`refined` (échantillon) | 45 | 5 (11,1 %) | 4 (soit 20 % au total) |
| `diverges` | 14 | 1 fausse | 8 à requalifier ou resserrer |
| `absent` | 14 | 0 absent faux, 1 partiel | 0 |
| `contract_beyond_adr` | 10 | 0 clause sans rapport | 2 |

## 11. Avis et traitement des dispositions v4 non confirmées

**Avis : accepté sous corrections listées.** Les 95 décisions d'amendement (statut, résumé, citation) sont utilisables par l'aval en l'état, sous réserve d'AM1-61. Les statuts `in-force` et `superseded` du corps v4 ne doivent pas servir aux lots suivants avant levée des 5 bloquants, car ils se propageraient aux modèles (empreinte SHA-256 contre HMAC, contrôles d'Orion sur la réponse, correspondance des clés, préfixes HKDF). Le classement des non confirmées en `unclear` est une lecture défendable et plus prudente que `in-force` ou `historical` : l'ADR dit « historique », pas « caduc », et ni l.953-959 ni un amendement ne tranche ; l'aval applique (R1) à (R4) du §4.3, sans arbitrer ADR/contrat.

## 12. Périmètre NON couvert

Contrat §16, §20.1, §20.2, §22 non relus ; ADR-001, ADR-002, ADR-008 et `ROTATION-CERTIFICATS.md` non lus (V-02, A-AM1-48, A-AM1-70, A-AM2-18 en dépendent) ; ~10 % seulement des 170 `same`/`refined` rouverts par moi (45 + les 40 du producteur) ; contrat non relu en entier pour la recherche de W ; B-17/B-26 partiellement ; aucun Rust, aucun outil de preuve, aucune conclusion sur une obligation.

## Contre-revue des corrections (commit 91b80bc9)

Méthode : `git diff c28aeee4..91b80bc9`, ADR et contrat rouverts aux lignes ; graine 20261210 pour les tirages (15 `A-V4` `in-force` `same`/`refined`, 20 `unclear` sur 78). Script relancé : sortie identique à AUD-02.md §10 (161/72/18/7 ; 136/41/2/79 ; `errors: 0`). Altérations du nouveau contrôle `basis_scope` : (A) `in-force` avec `basis_scope: none` : détecté ; (D) valeur de vocabulaire inconnue : détectée ; (B) `basis` remplacée par « l.800 : phrase sans rapport » : **non détecté** ; (C) A-V4-30 promue `in-force` avec une basis générique l.953-954 : **non détecté**. Le contrôle ne vérifie que la présence d'un numéro de ligne d'amendement ou d'en-tête.

### État des constats de la première revue
- **Bloquants** : 1 (A-V4-27/-30) corrigé : 27a sujet `in-force`, 27b et -30 `unclear`, V-01 ouverte avec deux lectures. 2 (W-01) corrigé quant au fond : V-11, A-V4-48b, A-V4-47 `partial` (placement : voir C-1). 3 (A-V4-63) corrigé : 63a « auto-signé » `superseded`, 63b `unclear` (l.343-346 relue : lignes conformes). 4 corrigé pour A-V4-98 (`unclear`) ; A-V4-95 scindée, résiduel en C-3. 5 (A-V4-127) corrigé : 127a (trois étapes, l.958) `in-force`, 127b `unclear` (« dans cet ordre » l.629-633 conservé).
- **À corriger** : (1) les 8 `in-force` sans basis : 04, 08, 34, 36, 44, 46, 108 `unclear`, 64 scindée : corrigé. (2) `basis_scope` sur les 161 entrées : fait, mais voir C-2. (3) A-AM1-09 `refined` : corrigé. (4) A-AM1-48 scindée (48a `absent`, 48b `refined`, C-03.3-04) : corrigé. (5) A-AM1-61 scindée, 61b `superseded` par A-AM3-07 avec récence l.12-13 et note « déduit » : corrigé. (6) DPAPI : basis de A-V4-92 et -107 et ligne 7 du §3 corrigées (l.863-864 cité). (7) A-V4-33, -132 `partial` : corrigé. (8) A-V4-107 reste `unclear` (non `superseded`), A-V4-38 scindée, A-V4-117 `in-force` (l.913-915) : corrigé. (9) `relation` de A-V4-04, -23, -69, -77 (`absent`), -121 : corrigé. (10) V-02 « apparente » : corrigé. (11) V-03, V-04, V-05, V-07, V-08, V-09 requalifiées : corrigé, sauf C-1. (12) ligne 5 du §3 : corrigé. (13) A-AM1-02 : corrigé.
- **Mineurs** : A-AM1-38 cite l.12-13 : corrigé ; A-V4-05, -34, -102, A-AM2-09 : corrigés (102 scindée) ; V-10 : l'écart (enrôlement, l.269) est dit mais la phrase « Sans effet sur un modèle » est restée (AUD-02.md §4.1) ; en-tête ADR l.2-3 signalé, non corrigé (accepté) ; `verdict: ouverte` conservé.

### Scissions (17 : 15 `A-V4`, 2 `A-AM1`)
Chaque moitié relue avec sa citation, sa `basis` et son statut ; la somme des deux reprend la disposition d'origine sans perte ni ajout pour 03, 27, 38, 48, 54, 56, 58, 64, 102, 103, 114, 127, 130, A-AM1-48, A-AM1-61 (61a l.979-982 + 61b l.980-981 : les deux phrases d'origine, aucune valeur perdue). Réserves : **A-V4-95** (95a l.501-502 et 95b l.504-506 laissent la l.503 hors des deux plages ; 95a porte encore « profil local dont la clé publique dérivée est la clé admise » en `superseded`, alors que le contrat garde une correspondance par clés, C-15.2-84, -87 : mélange de deux objets) ; **A-V4-63a** (`superseded` mais « épinglé » subsiste, C-13-70, sans `partial`). Les 95 décisions d'amendement n'ont pas changé de sens : seuls `note`, `relation` (AM1-09, AM2-09 `refined`) et `basis` (AM1-38) bougent ; 72 `AM1` après scissions.

### Règle R1-R4 sur le corps v4
- **42 `in-force`** relus un par un : la basis cite une ligne qui nomme le sujet dans les 42 ; 3 libellés `basis_scope: detail` sont trop forts (C-2). **28 passages à `unclear`** (24 entrées d'origine, 4 moitiés supplémentaires) : aucune sur-correction nette ; débattables : A-V4-88 (« monotone des deux côtés », l.957, vise le plancher, pas le hot-reload) et les valeurs 8 par minute / 30 s (54b, 58b, 114b, 130b : l.953 « tels que décrits » + « limites de source »), classement prudent cohérent avec R4. **20 autres `unclear`** (A-V4-11, 16, 24, 30, 36, 40, 60, 61, 65, 68, 70, 71, 86, 95b, 106, 107, 114b, 121, 122, 133) : aucune phrase d'amendement ni du contrat ne les confirme ou renverse ; A-V4-60 et -121 `refined` correct.
- **Quatre points contestés.** (1) A-V4-52 : **producteur suivi** : l.241-244 appartient à « Choix des paramètres » (l.224) dont l.955-956 reprend « leur justification de paramètres » ; `basis_scope: detail` juste. (2) A-V4-49 : **suivi** : l.991-992 « Les PSK négociés ne sont pas persistés » couvre « jamais écrit sur disque » ; « 32 octets » retiré. (3) A-V4-96/-97 `superseded` : **suivi** (§8 « document `.orion` qui est un secret [...] Ce modèle est abandonné », l.864-868) ; incohérence résiduelle à signaler : A-V4-98 (même §8, même chemin d'émission) reste `unclear`. (4) `relation: diverges` sur A-V4-65/-68 : **accepté avec réserve** : la nature est portée par `note`, V-07 en 4.3 et R3 ; l'aval ne doit jamais lire `diverges` sans le statut et la liste.

### Divergences et listes
V-10 seule en 4.1 (A-AM1-02) ; 4.2 : V-03, V-04, V-11 et deux tensions ; 4.3 : V-01, V-02, V-05, V-07, V-08, V-09. Verdicts V-01 à V-10 conformes à ma revue. **12 `diverges`** (A-V4-27b, -30, -48b, -59, -61, -65, -68, -93, -106, -126 ; A-AM1-02, -49) et **15 `absent`** (A-V4-17, -20, -22, -25, -52, -53, -77, -104, -123, -125, -133, -134 ; A-AM1-48a, -70 ; A-AM2-18) : cohérents avec les textes ; A-V4-77 `absent` relu (C-12.3-42 et C-14-15 ne portent pas « le prochain connect »). **15 `A-V4` `in-force` `same`/`refined` tirées** (05, 09, 28, 32, 51, 56a, 58a, 62, 81, 87, 90, 113, 127a, 130a, 143) rouvertes sur le contrat : 0 erreur franche, 2 imprécisions (143 : l'alternative écartée n'est pas dans le contrat, `refined` correct ; 62 : « signe » retiré, ordre de signature non fixé par le contrat).

### Nouveaux constats
**Bloquants : aucun.**
**À corriger (3)**
- C-1 : V-11 (A-V4-48b `unclear`, corps v4 contre contrat l.1475-1476) est rangée en 4.2 « tensions internes à l'ADR » ; elle relève de 4.3 (disposition v4 non confirmée en écart) ; l'amendement l.913-915 ne retire pas le préfixe (le dit elle-même).
- C-2 : `basis_scope: detail` sur A-V4-28, -29, -143 alors que la basis n'est que « les deux modes v5 [...] tels que décrits » / « le second port UDP et son rôle » (l.953-954) : le détail (slot PSK frais, rejet par le client, alternative écartée) n'y est pas nommé ; R4 appliqué plus largement qu'à 27b/30 : passer en `subject` ou documenter.
- C-3 : A-V4-95a/95b (plage l.503 non couverte, correspondance par clés partagée entre `superseded` et `unclear`).
**Mineurs (3)** : A-V4-63a sans `partial` ; AUD-02.md §4.1 V-10 « Sans effet sur un modèle » ; A-V4-23 `in-force` de sujet dont le résumé garde « stockage absent, port fermé, identité invalide » que la basis l.932-934 ne couvre pas (la note le dit).

### Taux d'erreur mis à jour
`in-force` v4 : 0 basis sans rapport sur 42 ; 3 libellés d'échelle trop forts (7 %) ; `superseded` : 0 statut faux, 2 réserves (95a, 63a) sur 41 ; `same`/`refined` `in-force` tirées : 0 sur 15 (2 imprécisions) ; `unclear` (20 tirées + 28 nouvelles) : 0 reclassement nécessaire, 5 débattables ; scissions : 15 sur 17 sans réserve ; amendements : 0 régression, 0 erreur.

### Périmètre encore non couvert
ADR-001, ADR-002, ADR-008, ROTATION-CERTIFICATS.md (V-02, A-AM1-48a, -70, A-AM2-18) ; contrat §16, §20.1, §20.2, §22 ; contrat non relu en entier ; relation `same`/`refined` des `A-V4` `unclear` et des `A-AM…` non rouverte hors tirages ; B-17, B-26 partiels ; aucun Rust.

### Réserves pour l'aval (dont AUD-04)
1. `status_v5` : `in-force` = nommé l.953-959 ou repris par un amendement, pour le sujet ou le détail indiqué par `basis_scope` ; `unclear` = ni confirmé ni renversé, aucune exigence n'en est tirée (R3) ; `superseded` d'une entrée `partial: true` ne vaut que pour la partie dite en `note`.
2. `basis_scope: subject` : ne reprendre que le sujet ; `detail` : la basis nomme le contenu, sauf A-V4-28, -29, -143 (C-2).
3. `relation: diverges` ou `absent` sur une entrée `unclear` n'est pas une divergence ADR en vigueur ↔ contrat : lire avec la liste 4.1/4.2/4.3 ; seule V-10 est en 4.1. La valeur filaire vient du contrat ; V-01 et V-11 sont `ouvertes` et non arbitrées.
4. AUD-04 reprend : V-01, V-11, V-07 (comme dispositions v4 non confirmées), V-04 (essai V1 : A-AM1-61b recouverte par récence) et V-03 comme tensions à ne pas modéliser ; A-AM1-48a, -70, A-AM2-18 attendent ROTATION-CERTIFICATS.md.

**AVIS FINAL : accepté avec réserves listées** (C-1, C-2, C-3 et les trois mineurs à corriger sans bloquer l'aval ; réserves 1 à 4 à porter).
