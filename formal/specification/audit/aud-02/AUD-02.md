---
task: AUD-02
batch: B05
repo_sha: c28aeee48e01a41888830de692f5389accb9a062   # tête du worktree au début des corrections après revue B05 (production initiale : e0cd17a5) ; sources normatives lues à la baseline_revision fced071d8946c6a9c04ce050b06a9d36b11aafc3, inchangées à la tête
inputs:
  - path: docs/adr/ADR-005-NEGOCIATION-DE-CLE.md   # lu en entier (1111 lignes)
    git_blob_or_sha256: 8d91986999003a10013a4cf45593d157c5b883a2   # git rev-parse fced071d:docs/adr/ADR-005-NEGOCIATION-DE-CLE.md
  - path: docs/specification/NEGOCIATION-DE-CLE-V5.md   # préambule l.1-337, §17 à §19, §20.0, §21 lus directement ; §1 à §15 par l'index AUD-01 puis réouverture aux lignes citées
    git_blob_or_sha256: 01e1ba3f8f380dfd5e8abbd887772b0be99528ed   # git rev-parse fced071d:docs/specification/NEGOCIATION-DE-CLE-V5.md
  - path: formal/specification/audit/aud-01/clauses-01-10.yaml
    git_blob_or_sha256: 1a749d47d18747066a07e559b6f9fb68facd7a87
  - path: formal/specification/audit/aud-01/clauses-11-15.yaml
    git_blob_or_sha256: 0911d114cdf73e7840f743efa550c9c549aafcf8
  - path: formal/specification/audit/aud-01/README.md   # §1, §4 et encadré de réserves
    git_blob_or_sha256: b69d5b85556468f60831c3da136d22ec8d517e23
  - path: formal/specification/audit/aud-01/README-11-15.md   # encadré de réserves et §4
    git_blob_or_sha256: 5971e0154a022081a7ae97fcbfa9895da2fdba9d
  - path: formal/specification/audit/aud-02/REVIEW-B05-AUD-02.md   # lu en entier
    git_blob_or_sha256: 3043c9bea92c3032a10404ffe8dc6870e0d05de6
  - path: formal/governance/OPEN-QUESTIONS.md
    git_blob_or_sha256: f6caff44bee2bbd00a6d24029a8f1e7263231baf
  - path: formal/specification/NORMATIVE-COVERAGE.md   # ligne « Amendements v5 de l'ADR-005 »
    git_blob_or_sha256: 45c5a24121a66180fd02123eb6d81801ff5cc9b2
  - path: formal/governance/tools-pin/RESULT-HEADER.md
    git_blob_or_sha256: ce48fa35ea97476d321e939d9a7e5c5d514570b5
  - path: AGENTS.md   # section « Source of truth »
    git_blob_or_sha256: 2a6c64c2d8588fd0b0e1c722cdfe273577a1f328
tool:
  - name: python3 + PyYAML
    version: "3.12.3 / 6.0.1"
command: >-
  python3 formal/specification/audit/aud-02/check_decisions.py
bounds: n/a (lecture manuelle ; aucun outil de preuve, aucun build ; auto-contrôle par échantillon, graine 6031)
verdict: ouverte
limits: >-
  Matrice produite par un agent, relue une fois (REVIEW-B05-AUD-02.md, « accepté sous corrections listées »), corrections appliquées et non re-vérifiées. Le contrôle mécanique garantit citations de l'ADR, ancres de lignes et ids de clauses,
  pas la fidélité des résumés ni des statuts. Contrat §16, §20.1-20.2, ADR-001, ADR-002, ADR-008 et ROTATION-CERTIFICATS.md non lus ;
  les rapprochements §1 à §15 reposent sur l'index AUD-01 (revu mais non intégralement vérifié), rouvert aux lignes des clauses pour chaque écart.
  Aucun verdict sur une obligation, aucun arbitrage ADR/contrat, aucune conclusion sur le Rust. Reprise possible : relecture indépendante des entrées `unclear`, `diverges`, `absent`.
reviewer: REVIEW-B05-AUD-02.md (relecteur indépendant Claude Sonnet 5.5, distinct du producteur) ; corrections appliquées, non re-vérifiées par le relecteur
artifacts: n/a (aucun artefact hors Git)
---

**Statut de revue.** Accepté avec réserves par le relecteur indépendant
([REVIEW-B05-AUD-02.md](REVIEW-B05-AUD-02.md), contre-revue du commit
`91b80bc9`). Trois points « à corriger » restent ouverts et ne sont pas
appliqués dans ce texte : C-1, la divergence V-11 (préfixes de longueur dans
`info`) est rangée parmi les tensions internes à l'ADR alors qu'elle oppose le
corps v4 au contrat ; C-2, `basis_scope: detail` est trop fort sur A-V4-28,
A-V4-29 et A-V4-143, dont la base ne nomme que le sujet ; C-3, la scission
A-V4-95a/95b laisse la ligne 503 non couverte et partage la correspondance
par clés entre deux statuts. Règles de lecture pour l'aval, en fin de revue :
`in-force` vaut pour le sujet ou le détail indiqué par `basis_scope` ;
`unclear` ne fonde aucune exigence ; `diverges` ou `absent` sur une entrée
`unclear` n'est pas une divergence entre l'ADR en vigueur et le contrat ; la
valeur filaire vient du contrat. Cet audit n'arbitre pas entre les deux
textes.

# AUD-02 / B05 : amendements de l'ADR-005 et contrat v5

Fichiers : `decisions.yaml` (258 entrées + 28 règles du contrat au-delà de l'ADR), `check_decisions.py`, ce fichier.
Toutes les lignes sont celles de la baseline `fced071d` (ADR 1111 lignes, contrat 3145). Les clauses `C-…` renvoient à l'index AUD-01 ;
les `§x:a-b` sont des lignes du contrat lues directement. « Statut » ci-dessous est toujours `status_v5` : `in-force`, `superseded`, `historical`, `unclear`.
Une relation `n/a` marque une décision remplacée ou historique : c'est la décision qui la remplace qui porte le rapprochement avec le contrat.

## 1. Hiérarchie des sources, telle que chaque texte la déclare

| Source | Phrase | Ce qu'elle établit |
| --- | --- | --- |
| ADR l.9-13 | « Le corps de cet ADR décrit le protocole **v4**, conservé comme historique. [...] Les amendements en fin de document renversent plusieurs décisions du corps ; le plus récent fait foi en cas de contradiction. » | Entre parties de l'ADR : amendement récent > amendement ancien > corps. Rien ne dit qui l'emporte sur le contrat. |
| ADR l.754-755 | « La plupart se traitent par ajout et n'engagent pas cet ADR : ils sont dans la spécification. » | Des ajouts du contrat n'ont volontairement aucune décision d'ADR (voir §6). |
| ADR l.953 | « Restent en vigueur, tels que décrits dans le corps de l'ADR : [...] » | Seules les dispositions v4 de cette liste sont confirmées ; les autres ne sont ni confirmées ni remplacées si aucun amendement ne les renverse. |
| Contrat l.3-5 | « Cette note reste un **contrat à finir d'implémenter**, pas une description du système. » | Le contrat est la cible, partiellement servie. |
| Contrat l.234-243 | « Elle complète ADR-005, dont l'amendement du 6 août 2026 porte les décisions qui renversent des choix antérieurs. [...] La v4 n'est conservée que comme historique. » | Le contrat reconnaît à l'amendement du 6 août la portée des renversements. |
| Contrat l.277-279 | « Trois de ces changements renversent une décision de l'ADR-005 [...] L'amendement de l'ADR porte le raisonnement. » | Comptage différent de l'ADR (V-10). |
| AGENTS.md | « Accepted ADRs: architectural intent and security decisions. [...] Specifications: protocol/wire behavior » ; « If code and an accepted ADR disagree, do not silently choose one. » | Répartition ADR = intention, contrat = comportement filaire ; pas d'arbitrage silencieux. |
| NORMATIVE-COVERAGE.md | « Vérifier la hiérarchie des décisions de négociation, retrait et renouvellement avec le contrat. Le corps v4 est historique. » | Confirme la consigne de ce lot. |

Conclusion de lecture : aucun des deux textes n'ordonne l'ADR et le contrat entre eux. Les écarts du §4 sont listés sans arbitrage ; les lots aval les portent comme `ouverte`.
Règle de lecture du corps v4 (proposée par la revue B05, appliquée à toutes les entrées `A-V4`) : **R1** entre parties de l'ADR, l'amendement le plus récent l'emporte (l.12-13) ; **R2** une disposition v4 n'est `in-force` que si l.953-959 la nomme ou si un amendement la reprend, et seulement pour le sujet nommé ; **R3** `unclear` = ni confirmée ni renversée, aucune exigence n'en est tirée, le contrat reste la seule source de valeur filaire ; **R4** pas de promotion d'un détail sur la foi de « tels que décrits ». Le champ `basis_scope` (`subject`, `detail`, `none`) le consigne ; `partial: true` marque un remplacement partiel (la `note` dit ce qui survit).

## 2. Synthèse

Par partie (sortie du script, §11) : A-V4 161 entrées (146 initiales, 15 issues de scissions), A-AM1 72, A-AM2 18, A-AM3 7.

| Partie | en vigueur | remplacées | historiques | incertaines |
| --- | ---: | ---: | ---: | ---: |
| A-V4 (corps, l.1-747) | 42 | 39 | 2 | 78 |
| A-AM1 (6 août) | 69 | 2 | 0 | 1 |
| A-AM2 (8 août) | 18 | 0 | 0 | 0 |
| A-AM3 (9 octobre) | 7 | 0 | 0 | 0 |
| Total | 136 | 41 | 2 | 79 |

Relations : `same` 130, `refined` 58, `diverges` 12, `absent` 15, `n/a` 43 (41 remplacées, 2 historiques). Dans A-V4 : `basis_scope` `detail` 63 (32 `in-force`, 31 `superseded`), `subject` 31, `none` 67 ; 8 entrées `partial`.

| Thème | en vigueur | remplacées | historiques | incertaines |
| --- | ---: | ---: | ---: | ---: |
| algorithms | 10 | 2 | 0 | 1 |
| anti-replay | 6 | 1 | 0 | 2 |
| authentication | 6 | 3 | 1 | 6 |
| client-identity | 1 | 2 | 0 | 4 |
| derivation | 0 | 1 | 0 | 3 |
| enrollment | 7 | 6 | 0 | 2 |
| floor | 5 | 1 | 0 | 3 |
| limits | 10 | 4 | 0 | 5 |
| modes | 12 | 1 | 0 | 7 |
| other | 3 | 0 | 0 | 5 |
| persistence | 4 | 0 | 0 | 7 |
| release | 19 | 1 | 0 | 0 |
| renewal | 13 | 2 | 0 | 1 |
| sequence | 8 | 1 | 0 | 10 |
| session-liveness | 8 | 11 | 0 | 1 |
| threat-model | 6 | 3 | 0 | 10 |
| transport | 18 | 2 | 1 | 12 |

Lecture : `session-liveness` est le thème le plus renversé (11 sur 20) ; `sequence`, `threat-model`, `transport` et `persistence` concentrent les `unclear` (détails que ni l.953-959 ni un renversement n'atteignent).

## 3. Sort des neuf sous-sections de la Décision v4

| § v4 (lignes) | Sort en v5 | Phrase d'amendement à l'appui | Ids |
| --- | --- | --- | --- |
| 1. Trois modes (131-144) | `classic` renversé ; `static_psk` et `ml_kem` (sujet) en vigueur ; le mécanisme « empreinte » du PSK statique non confirmé (`unclear`, V-01 ouverte) | l.925 « `classic` n'existe pas dans le protocole de négociation v5 » ; l.953-954 « les deux modes v5 choisis par le client et jamais substitués » | A-V4-26 à -30 ; A-AM1-42 à -45, -50, -56 |
| 2. Ancre ML-DSA-65 (146-198) | Algorithme, certificat gateway auto-signé et empreinte `serde_json` renversés ; « TLS n'est pas l'ancre » (sujet) en vigueur ; détails (ECDSA, certificat client, canonique) `unclear` ; migration v3-v4 historique | l.841 ; l.937 ; l.847-848 ; l.955 | A-V4-31 à -45 ; A-AM1-17, -19, -46 |
| 3. Dérivation (200-281) | ML-KEM-1024, HKDF-SHA-512, rejet de KMAC en vigueur ; salt renversé (challenge) ; `info` : préfixes de longueur non repris (V-11) ; fenêtre de rejeu levée ; horodatage secondaire, 30 s `unclear` | l.955-956 ; l.818-819 ; l.816 ; l.829-832 ; l.913-915 | A-V4-46 à -57 ; A-AM1-13 à -16, -37 |
| 4. Méthode (283-414) | Retry et limites de source (sujet), pose avant annonce, progression de handshake côté Orion en vigueur ; valeurs et ordre `unclear` ; commit « ACK » non repris (V-07) ; étape 9 renversée ; contrôles d'Orion sur la réponse `unclear` hors « auto-signé » | l.956-958 ; l.892-894 ; l.763-764 ; l.937-938 | A-V4-58 à -72 ; A-AM1-29, -65 |
| 5. Session ouverte (416-462) | Renversé pour l'essentiel (8 `superseded` sur 10) ; A-V4-77 (« prochain connect ») `unclear` ; MTU 1200 en vigueur | l.763-766 « Ce choix est abandonné » ; l.1044-1048 ; l.959 | A-V4-73 à -82 ; A-AM1-03, -04, -09 ; A-AM2-05, -06 |
| 6. Plancher (464-484) | Sujet en vigueur ; `classic` retiré de l'ordre ; règle propre au hot-reload `unclear` | l.957 ; l.932-934 | A-V4-83 à -90 ; A-AM1-45, -53 |
| 7. Identité cliente (486-506) | Modèle « naît sur le poste opérateur » abandonné ; DPAPI cité l.863-864 dans le modèle abandonné, non nommé comme remplaçant (l.868-869) ; règle de correspondance par clés non remplacée (`unclear`) | l.868 « **Ce modèle est abandonné.** » | A-V4-91 à -95b ; A-AM1-22 |
| 8. Enrôlement (508-569) | Document secret et chemin par API abandonnés ; amorçage hors API non visé (`unclear`) ; `static_psk` non proposé non mentionné | l.868-874 | A-V4-96 à -101 ; A-AM1-23 à -28 |
| 9. Persistance (571-582) | Non traitée en bloc ; CA-PQ, clé ML-DSA gateway, PSK statique confirmés ; reste `unclear` | l.858 ; l.937-939 ; l.780 | A-V4-102a à -109 |

## 4. Divergences et écarts, en trois listes (aucune arbitrée)

**4.1 Divergences ADR en vigueur ↔ contrat.** Une seule après revue.
**V-10 · portée · nombre de renversements.** A-AM1-02. ADR l.756-758 « Quatre décisions initiales » ; contrat l.277-279 « Trois de ces changements renversent une décision de l'ADR-005 ». Seul objet d'écart : l'enrôlement (ADR point 4), rangé dans le tableau du contrat (n° 14, l.269) sans être compté. Sans effet sur un modèle.
Raffinement (ex-divergence V-06, retirée) : A-AM1-09, `refined`. Seuils 150 s et 300 s identiques ; l'ADR borne le retrait au PSK négocié (l.778-780, 922-923) ; le contrat ajoute la condition « reçu de commit `ml_kem` » (l.2166), trois tentatives (l.2155-2156), onze secondes (l.2159-2162, Q-02).

**4.2 Tensions internes à l'ADR.**
**V-03 · état d'avancement du cycle des certificats.** A-AM1-49 (`unclear`) : l.946-948 « Aucun de ces éléments ne doit être présenté comme déjà implémenté » (6 août) contre le corps l.709-713 (ajout postérieur au 8 octobre, A-V4-140) ; le contrat l.3106 « Le cycle complet des certificats est implémenté » suit le corps. État daté, non décision de comportement.
**V-04 · l'essai V1 est-il bloquant ?** A-AM1-61a (`in-force`, `same`) et 61b (`superseded` par A-AM3-07). l.979-981 « seul essai bloquant [...] précède l'écriture du chemin de renouvellement » contre l.1108-1110 (V1 « reste à faire sur cible », chemin décidé) ; règle de récence l.12-13, appliquée comme pour A-AM1-38. Le contrat, daté du même 2026-10-09, suit l'amendement du 9 octobre (l.2828) : pas de divergence ADR en vigueur ↔ contrat ; la reconnexion §12.3 est identique.
**V-11 · préfixes de longueur des clés WireGuard dans `info` (nouvelle, W-01).** A-V4-48b (`unclear`, `diverges`) ; A-V4-47. ADR l.213-214 et l.219-220 : `len(clé WG client) ‖ clé WireGuard client ‖ len(clé WG gateway) ‖ clé WireGuard gateway`, « préfixées de leur longueur » ; contrat l.1475-1476 `K_O:32 || K_H:32` sans préfixe, l.1481-1482 seuls les champs de longueur variable (`SN`) le sont ; l'amendement l.913-915 (« forme binaire de 32 octets dans les signatures et le HKDF ») lit dans le sens du contrat sans retirer le préfixe. La sortie HKDF diffère octet pour octet : un modèle suit le contrat ; le corps v4 ne doit pas servir à définir `info`.
Autres tensions : A-AM1-38 (21 h 36, l.919-920) `superseded` par A-AM3-02 (80 %, l.1094-1096) par récence, citée dans la `basis` ; keep-alive « configuré » (A-AM1-10) contre « posé par la gateway » (A-AM1-59), le contrat suit le second.

**4.3 Dispositions v4 non confirmées, en écart ou sans équivalent dans le contrat** (statut `unclear` ou `in-force` de sujet ; R3).
**V-01 · valeur · SHA-256 du PSK statique contre engagement HMAC.** A-V4-27b, -30, -59, -61 (tous `unclear`, `diverges`). ADR l.136 « retrouvé par comparaison d'empreinte », l.143, l.326 ; contrat l.1393 « La v5 remplace l'empreinte par un engagement lié à la transaction » (l.1396-1405, C-07.1-13, §13 l.2280). Deux lectures consignées, question ouverte : l.953-954 reprend le titre du §1 (donc le sujet « modes ») ; l.754-755 dit que la plupart des constats n'engagent pas l'ADR. Observable : corrélation de sessions (contrat l.1386-1391).
**V-02 · DNS du client (divergence apparente).** A-V4-126. ADR l.624-625 « Levé par F7 le 21 novembre 2026 » ; contrat l.2724 « Il ne tunnelle pas le DNS du client ». l.2724 énumère ce que le protocole ne revendique pas ; l.624-625 date une limite levée ailleurs (ADR-001, non lu), après la note du contrat (l.231, 2026-08-09). Objets non démontrés identiques.
**V-05 · ordre des contrôles de la requête.** A-V4-60, `refined`. ADR l.330-332 (énumération, sans dire que c'est un ordre) ; contrat l.2251-2263 « dans cet ordre » (plancher au rang 6, signature au rang 9). Écart net seulement sur plancher/signature.
**V-07 · rollback sur ACK non livré.** A-V4-65, -68 (`unclear`, `diverges`). ADR l.350-354, 364-366 ; contrat l.1516-1517 « Le commit signé est le point de non-retour. Il n'existe aucun rollback après son émission. », l.1511-1514 (« La v4 tenait deux sémantiques à la fois »). Le contrat nomme lui-même ce modèle « v4 » ; l.994-998 (« La perte du commit est tolérée ») s'accorde avec lui : disposition v4 non reprise, non divergence ADR en vigueur ↔ contrat (B-11).
**V-08 · nom d'identité dans le profil.** A-V4-93, -106. ADR l.496, 579 ; contrat l.145-146 « le profil n'en porte pas » : choix d'implémentation (l.121-155, branche non fusionnée) face à une disposition du §7 que l.868 abandonne ; non divergence de spécification.
**V-09 · terminologie « ACK », « accusé », `active`.** A-V4-17, -65. Corps v4 : « ACK » = commit signé de la gateway (l.102, 351-354) ; amendement l.995 et contrat §11.5 (l.1693-1696) : « accusé applicatif » / `commit_ack` = message du client, écarté ; contrat l.1204 « l'accusé final » = commit ; `active` devient `preparing` (C-11.1-25).

## 5. Décisions sans porteur trouvé dans le contrat

Motifs cherchés dans tout le contrat : `KMAC`, `BLAKE2`, `ECDSA`, `var/lib/helios`, `analyse de trafic`, `compromission`, `key_negotiation_port`, `fraîcheur`, `route interne`, `extension QUIC`, `5 secondes`, `UnsupportedPlatform`, `ancienne et la nouvelle` ; puis §17.3, §18, §19, §21. Formule : « non trouvé dans les clauses consultées ».

| Id | Statut | Disposition | Note |
| --- | --- | --- | --- |
| A-V4-52, -53 | in-force | sécurité effective du tunnel inchangée ; rejet de KMAC256 | l.241-244, 956 |
| A-AM1-48a | in-force | rotation de CA-PQ par double signature (la CA TLS « active/suivante », 48b, a un porteur : l.477-478, 514-516) | l.941-942 ; ROTATION-CERTIFICATS.md non lu |
| A-AM1-70 | in-force | révocation non instantanée sans canal de fraîcheur | l.1012-1017 |
| A-AM2-18 | in-force | distribution des transitions par la route interne du tunnel | l.1081-1086 |
| A-V4-17, -20, -22, -25, -77 | unclear | ACK de commit 5 s ; activation par `key_negotiation_port` ; échec sans TPM ; port non déplacé au hot-reload ; « prochain connect » | l.102, 115, 118-119, 127-129, 436 |
| A-V4-104, -123, -125, -133, -134 | unclear | `/var/lib/helios`, compromission de la CA, analyse de trafic, écran Profils, dépendance de test | l.577, 617-623, 668-681 |

## 6. Règles du contrat au-delà de l'ADR (borné aux thèmes des amendements)

Détail dans `decisions.yaml`, `contract_beyond_adr` (B-01 à B-28). Les clauses ont été choisies sur leur `summary` et leurs `lines` ; leurs lignes n'ont pas été rouvertes une à une (§13). B-04 et B-11 : l'ADR n'est pas muet (corps l.143, 326 ; l.994-998), le champ `adr` le dit ; B-17 et B-26 sont du détail (l.1095-1096, l.915-916).

| Thème | Items | Contenu (résumé) |
| --- | --- | --- |
| anti-rejeu par challenge | B-01 à B-03 | 45 s, un challenge par connexion ; empreinte TLS résolue avant challenge ; ciblage signé de la gateway |
| corrections de la revue amont | B-04 à B-06, B-10 à B-12, B-25 à B-28 | engagement HMAC ; bornes de `confirmation_timeout_secs` ; trois codes ; états et priorités du slot ; point de non-retour ; repos de 10 s ; classification des profils ; contrôles FIPS ; réparation après redémarrage ; admission en `ml_kem` |
| fermeture de QUIC, vivacité | B-07 à B-09 | idle 50 s, fenêtres 196620 ; keep-alive 25 s ; point de départ du silence |
| libération | B-13, B-14 | statuts HTTP, corps 32 Kio ; désinstallation, déconnexion pendant `preparing` |
| renouvellement | B-15 à B-18 | handshake forcé ; calendrier 1-15 min ; compteur `rx_bytes + tx_bytes` ; budget par identité |
| ML-DSA-87 | B-19 à B-21 | `ctx` et préfixe ; contrôles du certificat (825 jours) ; pipeline d'aléa |
| enrôlement | B-22 à B-24 | fenêtre 24 h, registre `0600` ; preuve HMAC et ordre ; import en quatre étapes |

## 7. Limites connues (ADR) et §21 du contrat

v4 : cache anti-rejeu (A-V4-135), preuve contrôlée par Orion (-136), chute du lien (-137), catégories NIST (-141) : remplacées, disparues du §21. DPAPI en WSL2 (-138) et effets matériels (-139) : subsistent (§21 l.3113-3116 ; le contrat ne reprend pas `UnsupportedPlatform`). Cycle des certificats (-140) : V-03. Profil hérité (-142) : reclassé `classic` (§19 l.2792).
AM1 §7 : cinq minutes (A-AM1-58, §21 l.3026), keep-alive posé (-59, l.3033), renouvellement non mesuré (-60, -61a, l.3063), `release` best-effort (-62, l.3045), interruption (-63, l.3058), redémarrage (-64, l.3073), verdict divergent (-65, l.3052), migration (-66, l.3080), confiance humaine (-67, l.3088), enrôlement (-68, l.3095), refus non constants (-69, l.3100) : toutes reprises. Révocation non instantanée (-70) : non trouvée dans §21. Le §21 ajoute « Le cycle complet des certificats est implémenté » (l.3106).

## 8. Modèle de menace de l'ADR et §17

« Arrête » (ADR l.590-603, 14 lignes) face à §17.1 (l.2657-2688, 32 lignes) : reprises (récolte passive A-V4-110, confusion de pair, flood source falsifiée, downgrade, pose partielle, vol DPAPI sans l'entropie applicative) ; modifiées (ML-DSA-87 ; flood par IPv4/`/64`, identité et plafond ; 35 s devenu 300 s) ; retirées comme revendications (rejeu immédiat et différé, remplacés par le challenge l.2661 ; l'horodatage n'est plus « le mécanisme anti-rejeu », §17.2 l.2694-2697) ; ajoutées (lignes en gras l.2661-2688 : autre gateway, corrélation `static_psk`, énumération des pairs, délai signé, point de non-retour, vieillissement, redémarrage, retrait par un autre pair, enrôlement). « N'arrête pas » (l.607-625) face à §17.3 (l.2711-2727) : reprises (saturation, poste compromis, révocation) ; non retrouvées : compromission de la CA, analyse de trafic ; DNS : V-02 ; ajoutées : détection non immédiate, verdict divergent, interruption du renouvellement, refus non constants. Questions ouvertes liées : Q-03, Q-04.

## 9. Dispositions `unclear`

79 entrées (78 dans le corps, 1 dans AM1). Raison : l'ADR dit le corps « historique » (l.9), pas « caduc » ; l.953-959 ne couvre pas tout et aucun amendement ne renverse ces points (R3). Aucune exigence n'en est tirée. Parmi elles 13 ont un sujet confirmé (`basis_scope: subject`, la `note` dit quoi) ; 65 n'ont aucune `basis`.

## 10. Sortie du script (`python3 formal/specification/audit/aud-02/check_decisions.py`, code 0)

```text
decisions by part: {'A-V4': 161, 'A-AM1': 72, 'A-AM2': 18, 'A-AM3': 7}
status_v5: {'historical': 2, 'in-force': 136, 'superseded': 41, 'unclear': 79}
relation: {'absent': 15, 'diverges': 12, 'n/a': 43, 'refined': 58, 'same': 130}
coverage A-AM1 (l.748-1018): 183/230 non-blank lines covered
coverage A-AM2 (l.1019-1087): 55/59 non-blank lines covered
coverage A-AM3 (l.1088-1112): 20/21 non-blank lines covered
beyond-ADR items: 28; baseline fced071d; errors: 0
```

Plages des amendements sans décision (aucune de plus de 15 lignes ; 52 sur 310) : titres 748, 760, 808, 834, 861, 887, 951, 966, 1019, 1025, 1042, 1068, 1088 ; raisonnement 762, 768-775, 782-788, 810-814, 836-839, 849, 863-866, 876-879, 889-890 ; fins de phrase 884, 904, 949. Aucune décision omise (confirmé par la revue). Le script contrôle désormais que toute entrée `A-V4` a un `basis_scope`, qu'une entrée `in-force` a un `basis_scope` autre que `none` et une `basis` dont une ligne tombe dans les amendements (l. >= 748) ou l'en-tête (l.9-13), et que `partial: true` a une `note`. Il ne prouve toujours ni la justesse d'un statut ni qu'une clause porte la disposition.

## 11. Auto-contrôle de la première version (avant revue)

13 des 14 `diverges` rouvertes sur les deux textes, 14 `absent` par motifs ; 40 entrées tirées (graine 6031) : A-AM1-40, -62, A-V4-127, -144, A-AM1-07, A-AM2-01, A-AM1-18, A-V4-49, A-AM1-33, A-V4-108, A-AM2-06, A-V4-105, A-V4-89, A-V4-96, A-AM2-08, A-V4-87, A-V4-42, A-V4-36, A-AM1-46, A-V4-83, A-V4-99, A-V4-12, A-AM2-17, A-V4-109, A-AM1-11, A-V4-141, A-V4-24, A-V4-71, A-V4-85, A-AM1-55, A-V4-132, A-V4-140, A-V4-16, A-V4-144, A-AM1-69, A-V4-143, A-V4-54, A-AM1-65, A-V4-29, A-AM1-06 (ids de la première version, à relire dans l'historique Git). Dix défauts corrigés alors (citations non littérales, renvois de lignes, plages §21/§13/§16, V-05/V-08/V-02, B-02, V-10).

## 12. Corrections après revue B05

Constat de REVIEW-B05-AUD-02.md → action (ids touchés). Chaque ligne citée de l'ADR et du contrat a été rouverte avant correction.
- **Bloquant 1** (A-V4-27 `in-force` / -30 `unclear`) → -27 scindée : 27a sujet `in-force`, 27b mécanisme « empreinte » `unclear`, `diverges` ; -30 aligné ; V-01 : deux lectures, ouverte.
- **Bloquant 2** (W-01) → V-11 ajoutée ; A-V4-48 scindée (48a liaison `refined`, 48b préfixes `unclear` `diverges`) ; A-V4-47 `partial`, renvoi à V-11 ; A-AM1-37 balisée.
- **Bloquant 3** (A-V4-63) → 63a « auto-signé » `superseded`, 63b contrôles d'Orion `unclear`, `same`.
- **Bloquant 4** (A-V4-95, -98) → 95a mécanisme `enroll --public-key` `superseded`, 95b correspondance par clés `unclear` `same` ; -98 `unclear`, remplacement déduit retiré.
- **Bloquant 5** (A-V4-127) → 127a (3 étapes nommées l.958) `in-force`, 127b (mTLS, ALPN, 64 Kio, cache) `unclear`.
- **R1-R4, `basis_scope`, partial** → champ ajouté aux 161 entrées `A-V4` ; 51 `in-force` repassées : A-V4-03, 54, 56, 58, 64, 102, 103, 114, 130 scindées (sujet `in-force`, valeur ou détail `unclear`) ; -04, 08, 34, 36, 42, 44, 46, 88, 108, 110, 131 passées `unclear` avec `note` ; -49 résumé réduit ; -117 passée `in-force` (l.913-915) ; -38 scindée (domaines `in-force`, sérialisation `unclear`) ; 40 `superseded` repassées : 33, 132 annotées `partial` (26, 35, 39, 47, 83, 111 `partial` aussi). 8 entrées `partial`.
- **A-AM1-61** → scindée comme A-AM1-38 (61b `superseded` par A-AM3-07, récence l.12-13) ; **A-AM1-38** : `basis` cite l.12-13. **A-AM1-09** `refined` (V-06 retirée des divergences). **A-AM1-48** scindée (W-02).
- **V-03, V-04, V-07, V-08, V-09** requalifiées (§4) ; V-01, V-02, V-04, V-05 resserrées ; V-10 : seul écart = enrôlement ; A-AM1-02 : note ramenée à l.754-755.
- **Erreurs `same`/`refined`** : A-V4-04, -23 (clauses sur la suppression du bloc), -77 (`absent`), -121 (`refined`), -69 (`refined`, 2 s contre 11 s), -05 (« ni clé privée »), -34, -102 (CA-TLS), A-AM2-09 (`refined`). Relecture du contrat aux `lines` de toutes les `A-V4` `in-force` `same`/`refined` restantes (40) : A-V4-29 (clauses mode ajoutées), -32 (ECDSA absent du contrat : `refined`), -51 (justification : `refined`), -56a (clauses §17.2), -62, -103a, -127a (clauses ajoutées), -143 (`refined`) ; les autres confirmées.
- **DPAPI** : basis « sans nommer DPAPI » fausse (l.864 le nomme) : A-V4-92, -107 corrigées ; ligne 7 du §3 corrigée ; ligne 5 : « en bloc » retiré ; A-V4-138 nuancée ; B-17, B-26 présentés comme détail.
- Mineurs : l'en-tête de l'ADR (l.2-3) ne cite que deux amendements alors qu'un troisième existe (l.4-7 le lie) : signalé, non corrigé ; `verdict: ouverte` conservé.

**Constats contestés.** (1) A-V4-52 (revue 4.1 : `basis` insuffisante) : conservée `in-force` ; l.241-244 est dans la section Choix des paramètres (l.224), dont l.955-956 reprend « leur justification de paramètres ». (2) A-V4-49 : non passée `unclear` ; l.991-992 (« ne sont pas persistés ») couvre « jamais écrit sur disque » ; seul « 32 octets » a été retiré du résumé. (3) A-V4-95/-98 : la revue classe 96-97 `superseded` correctement (document secret abandonné, l.868-874) ; maintenu. (4) Revue 3 (« V-07 non divergence ») : relation `diverges` conservée sur A-V4-65/-68 faute de valeur `relation` pour « disposition v4 non reprise » ; la nature est portée par la `note` et le §4.3.

Décomptes avant → après. Statuts : `in-force` 143 → 136, `superseded` 41 → 41, `historical` 2 → 2, `unclear` 55 → 79 (total 241 → 258). Relations : `same` 129 → 130, `refined` 41 → 58, `diverges` 14 → 12, `absent` 14 → 15, `n/a` 43 → 43.

## 13. Ce qui n'a pas été fait

- ADR-001, ADR-002, ADR-008, `ROTATION-CERTIFICATS.md`, `TESTING.md`, contrat §16 (sauf tableau), §20.1, §20.2, §22, `REVIEW-B03.md`, `REVIEW-B04a.md`, catalogue d'obligations, Rust : non lus.
- Les 130 `same` et 58 `refined` : les 40 `A-V4` `in-force` restantes ont été relues sur le contrat ; les entrées `A-AM…` reposent sur le résumé de la clause et l'échantillon de la revue (20 sur 72, aucune erreur franche). Lignes des 28 `contract_beyond_adr` non rouvertes une à une (10 relues par la revue).
- Aucune conclusion sur une obligation ; correctifs non re-vérifiés par le relecteur : verdict `ouverte`.
