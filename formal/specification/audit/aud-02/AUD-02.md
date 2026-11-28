---
task: AUD-02
batch: B05
repo_sha: e0cd17a5a45706f0a94723a2f2a05e4c8273bf0f   # tête de campagne à laquelle les entrées ont été lues ; sources normatives lues à la baseline_revision fced071d8946c6a9c04ce050b06a9d36b11aafc3, inchangées à la tête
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
  Matrice produite par un seul agent, non relue au moment de la remise. Le contrôle mécanique garantit citations de l'ADR, ancres de lignes et ids de clauses,
  pas la fidélité des résumés ni des statuts. Contrat §16, §20.1-20.2, ADR-001, ADR-002, ADR-008 et ROTATION-CERTIFICATS.md non lus ;
  les rapprochements §1 à §15 reposent sur l'index AUD-01 (revu mais non intégralement vérifié), rouvert aux lignes des clauses pour chaque écart.
  Aucun verdict sur une obligation, aucun arbitrage ADR/contrat, aucune conclusion sur le Rust. Reprise possible : relecture indépendante des entrées `unclear`, `diverges`, `absent`.
reviewer: relecteur indépendant, distinct du producteur (à attribuer ; non relu)
artifacts: n/a (aucun artefact hors Git)
---

# AUD-02 / B05 : amendements de l'ADR-005 et contrat v5

Fichiers : `decisions.yaml` (241 entrées + 28 règles du contrat au-delà de l'ADR), `check_decisions.py`, ce fichier.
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

Conclusion de lecture : aucun des deux textes n'ordonne l'ADR et le contrat entre eux. Les écarts du §4 sont donc listés sans arbitrage ; les lots aval doivent les porter comme `ouverte`.

## 2. Synthèse

Par partie, statut et relation (sortie du script, §11) : A-V4 146 entrées, A-AM1 70, A-AM2 18, A-AM3 7.

| Partie | en vigueur | remplacées | historiques | incertaines |
| --- | ---: | ---: | ---: | ---: |
| A-V4 (corps, l.1-747) | 51 | 40 | 2 | 53 |
| A-AM1 (6 août) | 67 | 1 | 0 | 2 |
| A-AM2 (8 août) | 18 | 0 | 0 | 0 |
| A-AM3 (9 octobre) | 7 | 0 | 0 | 0 |
| Total | 143 | 41 | 2 | 55 |

Relations : `same` 129, `refined` 41, `diverges` 14, `absent` 14, `n/a` 43. (Dans A-V4, 10 `in-force` sont `refined`, 1 `diverges` et 2 `absent` ; les 43 `n/a` sont les 41 remplacées et les 2 historiques.)

| Thème | en vigueur | remplacées | historiques | incertaines |
| --- | ---: | ---: | ---: | ---: |
| algorithms | 9 | 2 | 0 | 1 |
| anti-replay | 6 | 1 | 0 | 0 |
| authentication | 8 | 3 | 1 | 3 |
| client-identity | 1 | 2 | 0 | 4 |
| derivation | 1 | 1 | 0 | 1 |
| enrollment | 7 | 7 | 0 | 0 |
| floor | 6 | 1 | 0 | 2 |
| limits | 10 | 4 | 0 | 5 |
| modes | 13 | 1 | 0 | 5 |
| other | 3 | 0 | 0 | 5 |
| persistence | 5 | 0 | 0 | 4 |
| release | 19 | 1 | 0 | 0 |
| renewal | 12 | 1 | 0 | 2 |
| sequence | 8 | 1 | 0 | 8 |
| session-liveness | 8 | 11 | 0 | 1 |
| threat-model | 6 | 3 | 0 | 9 |
| transport | 21 | 2 | 1 | 5 |

Lecture : le thème `session-liveness` est celui où la v4 est le plus renversée (11 sur 20) ; `sequence` et `threat-model` concentrent les `unclear` (le corps v4 y décrit des étapes et des garanties que ni la liste de l.953-959 ni un renversement n'atteignent).

## 3. Sort des neuf sous-sections de la Décision v4

| § v4 (lignes) | Sort en v5 | Phrase d'amendement à l'appui | Ids |
| --- | --- | --- | --- |
| 1. Trois modes (131-144) | Renversé pour `classic` ; `static_psk` et `ml_kem` en vigueur ; choix par le client en vigueur ; « empreinte » du PSK statique non traitée (V-01) | l.925 « `classic` n'existe pas dans le protocole de négociation v5 » ; l.953-954 « les deux modes v5 choisis par le client et jamais substitués » | A-V4-26 à -30 ; A-AM1-42 à -45, -50, -56 |
| 2. Ancre ML-DSA-65 (146-198) | Renversé pour l'algorithme (ML-DSA-87), pour le certificat gateway auto-signé et pour l'empreinte `serde_json` ; principe « TLS n'est pas l'ancre » en vigueur ; migration v3-v4 historique | l.841 « Elle est prise ici : ML-DSA-87 » ; l.937 « n'est plus auto-signé » ; l.847-848 ; l.955 | A-V4-31 à -45 ; A-AM1-17, -19, -46 |
| 3. Dérivation (200-281) | ML-KEM-1024, HKDF-SHA-512, rejet de KMAC en vigueur ; sel enrichi du challenge ; fenêtre résiduelle de rejeu levée ; horodatage rétrogradé en contrôle secondaire | l.955-956 ; l.818-819 ; l.816 « Ce refus est levé » ; l.829-832 | A-V4-46 à -57 ; A-AM1-13 à -16 |
| 4. Méthode complète (283-414) | Préfiltrage, pose avant annonce et preuve de handshake en vigueur ; commit « ACK » et rollback sur ACK non livré non repris (V-07) ; étape 9 vivacité renversée ; rattrapage non mentionné | l.956-958 ; l.892-894 ; l.763-764 ; l.994-998 (implicite) | A-V4-58 à -72 ; A-AM1-29, -65 |
| 5. La session reste ouverte (416-462) | Renversé en bloc ; seuls MTU et 1200 octets restent ; la libération passe dans le tunnel | l.763-766 « Ce choix est abandonné » ; l.1044-1048 ; l.959 | A-V4-73 à -82 ; A-AM1-03, -04, -09 ; A-AM2-05, -06 |
| 6. Plancher (464-484) | En vigueur ; l'ordre à trois modes perd `classic` ; suppression du bloc de négociation = downgrade | l.957 « le plancher anti-downgrade monotone des deux côtés » ; l.932-934 | A-V4-83 à -90 ; A-AM1-45, -53 |
| 7. Identité cliente (486-506) | Modèle de l'identité née sur le poste opérateur et voyageant « une fois » abandonné ; DPAPI et nom d'entrée non mentionnés | l.868 « **Ce modèle est abandonné.** » | A-V4-91 à -95 ; A-AM1-22 |
| 8. Enrôlement complet (508-569) | Abandonné (`helios enroll`, document secret, deux chemins) ; la phrase sur `static_psk` non proposé par `enroll` non mentionnée | l.868-874 « un document qui n'est plus un secret » | A-V4-96 à -101 ; A-AM1-23 à -28 |
| 9. Données persistantes (571-582) | Non traitée en bloc ; lignes TPM, mémoire seule et PSK statique confirmées par recoupement ; lignes profil/DPAPI/emplacements non tranchées | l.858 (TPM) ; l.991-992 (non persistés) ; l.780 | A-V4-102 à -109 |

Dispositions v4 que les amendements ne mentionnent pas du tout (statut `unclear`, 53 entrées dans A-V4) : table des délais (10, 15, 45 s, ACK de commit 5 s), trame et 64 Kio, activation et démarrage (`key_negotiation_port`), signatures canoniques, rattrapage 3 tentatives à 2 s, `profiles.toml`, les lignes du modèle de menace, les alternatives écartées 3 et 4. Voir §10.

## 4. Divergences ADR et contrat

Chaque divergence a été déclarée après réouverture des deux textes aux lignes citées. Aucune n'est arbitrée.

**V-01 · valeur · SHA-256 du PSK statique contre engagement HMAC.** Ids A-V4-27, -30, -59, -61 (statut `in-force` pour -27, `unclear` pour les autres). ADR l.136 « retrouvé par comparaison d'empreinte » ; l.143 « seule l'**empreinte** du PSK circule » ; l.326 « une empreinte SHA-256 en `static_psk` ». Contrat l.1393 « La v5 remplace l'empreinte par un engagement lié à la transaction » (HMAC-SHA-256, l.1396-1405 ; C-07.1-13, l.976 ; §13 l.2280). Aucun amendement de l'ADR ne parle de l'engagement (l.754-755 renvoie à la spécification). Pour un modèle : le transcript signé de `static_psk` et l'observable (corrélation de sessions) dépendent de la source retenue ; la v4 est explicitement décrite comme corrélable (contrat l.1386-1391).

**V-02 · portée · DNS du client.** A-V4-126. ADR l.624-625 « Le DNS du client, hors tunnel à la rédaction de cet ADR. Levé par F7 le 21 novembre 2026 » ; contrat l.2724 « Il ne tunnelle pas le DNS du client » et l.441. La note du contrat est datée du 2026-08-09 (l.231), antérieure à F7 ; ADR-001 n'a pas été lu. Pour un modèle : l'hypothèse « DNS hors tunnel » n'est pas stable entre les deux textes ; elle n'entre pas dans les propriétés de négociation, mais dans l'observable de fuite.

**V-03 · portée · état d'implémentation du cycle des certificats.** A-AM1-49 (`unclear`). ADR l.946-948 « Aucun de ces éléments ne doit être présenté comme déjà implémenté » ; contrat l.3106 « Le cycle complet des certificats est implémenté ». Le corps de l'ADR (A-V4-140, l.709-713, ajout postérieur au 8 octobre) dit « implémentées », comme le contrat. Pour un modèle : ne rien déduire d'un statut d'implémentation ; la rotation relève de ROTATION-CERTIFICATS.md (non lu).

**V-04 · condition · l'essai V1 est-il bloquant ?** A-AM1-61 (`unclear`). ADR l.979-981 « c'est le seul essai bloquant de la v5 (§20.0), il précède l'écriture du chemin de renouvellement » ; contrat l.2828 « Essai bloquant levé par décision du 2026-10-09 ». L'amendement du 9 octobre (l.1108-1110) garde V1 « à faire sur cible » sans reprendre le caractère bloquant. Le repli (reconnexion complète, §12.3) est identique. Pour un modèle : la preuve du renouvellement reste conditionnelle à V1 dans les deux textes ; seul l'ordre d'écriture diffère.

**V-05 · ordre · contrôles de la requête.** A-V4-60 (`unclear`). ADR l.329-332 : empreinte TLS, certificat PQ et empreinte admise, puis « la fenêtre d'horloge, la signature, le plancher et le cache anti-rejeu ». Contrat l.2251-2263 (« dans cet ordre ») : horodatage au rang 2, plancher au rang 6, certificat PQ au rang 7, empreinte au rang 8, signature au rang 9, cache au rang 10. Réserve : l'ADR ne dit pas que son énumération est un ordre normatif, et sa phrase l.260-263 (horodatage « avant toute vérification de signature ») est compatible avec le rang 2. La divergence nette porte sur le plancher (après la signature dans l'ADR, avant dans le contrat). Pour un modèle : suivre le contrat pour l'ordre ; ne pas déduire une exigence de l'énumération v4.

**V-06 · condition · renégociation à 150 s.** A-AM1-09 (`in-force`). ADR l.792-794 « Orion renégocie à 150 secondes d'âge » sans condition ; contrat l.2166 « Le déclencheur exige un **reçu de commit `ml_kem`** » (un slot `static_psk` ou un tunnel `classic` n'est pas concerné, l.2166-2170), « bornée à trois tentatives » (l.2155-2156), onze secondes entre essais (l.2159-2162). Les seuils 150 s et 300 s sont identiques. Pour un modèle : l'ADR ne suffit pas à définir quand Orion renégocie ; la condition de mode et le budget viennent du contrat seul (voir Q-02).

**V-07 · condition et ordre · le commit est-il un point de non-retour ?** A-V4-65 et -68 (`unclear`). ADR l.350-354 « signe l'ACK tant que la transaction reste restaurable [...] Les données du slot précédent restent disponibles jusqu'à la livraison » et l.364-366 « ou si la réponse ou l'ACK ne peut pas être livré, Helios **restaure le slot précédent** » ; contrat l.1516-1517 « Le commit signé est le point de non-retour. Il n'existe aucun rollback après son émission. » et l.1580-1582 (restauration détruite à la signature). Le contrat décrit lui-même le modèle de l'ADR comme celui de la v4 (l.1511-1514). Aucun amendement ne retire l'ancien modèle ; l.994-998 (« La perte du commit est tolérée ») le contredit implicitement. Pour un modèle : deux sémantiques de rollback coexistent dans l'ADR ; la décision de contrat sans décision d'ADR explicite est B-11 (§6).

**V-08 · portée · nom de l'identité dans le profil.** A-V4-93 et -106 (`unclear`). ADR l.496 « Le profil VPN ne porte que le **nom** de l'entrée » et l.579 ; contrat l.145-146 « le document ne nomme aucune identité, et le profil n'en porte pas ». Le passage du contrat est un « Choix d'implémentation » (l.121-155, branche non fusionnée). Confiance moyenne : l'ADR amendé ne dit pas si le profil porte un nom d'identité.

**V-09 · terminologie · « ACK », « accusé », « active ».** A-V4-17, -65 ; A-AM1-65. Dans le corps v4, « ACK » désigne le commit signé envoyé par Helios à Orion (l.102, 351-354) ; dans l'amendement (l.995) et dans le contrat §11.5 (l.1693-1696), un « accusé applicatif » ou `commit_ack` est un message du client vers la gateway, écarté ; le contrat appelle encore le commit « l'accusé final » (l.1204). L'état v4 `active` devient `preparing` (C-11.1-25). Pour un modèle : ne pas traduire « ACK de commit 5 s » (l.102) en un délai d'accusé client ; il n'a pas de porteur trouvé dans le contrat.

**V-10 · portée · nombre de renversements.** A-AM1-02. ADR l.756-758 « Quatre décisions initiales » renversent ou restreignent ; contrat l.277-279 « Trois de ces changements renversent une décision de l'ADR-005 » (QUIC, signature, cache). L'enrôlement (ADR point 4) est compté par l'ADR, rangé dans le tableau du contrat (n° 14, l.269). Sans effet sur un modèle ; ne pas s'appuyer sur un décompte.

## 5. Décisions en vigueur sans porteur trouvé dans le contrat

Recherches : motifs `KMAC`, `BLAKE2`, `ECDSA`, `var/lib/helios`, `analyse de trafic`, `compromission`, `key_negotiation_port`, `fraîcheur`, `route interne`, `extension QUIC`, `5 secondes`, `UnsupportedPlatform` dans le contrat entier, puis lecture de §17.3, §18, §19, §21. Formule : « non trouvé dans les clauses consultées ».

| Id | Statut | Disposition | Note |
| --- | --- | --- | --- |
| A-V4-52 | in-force | sécurité effective du tunnel inchangée (BLAKE2s, 2^128) | l.241-244 ; C-04.4-01 ne traite que des catégories |
| A-V4-53 | in-force | rejet de KMAC256 | l.956 le confirme ; aucune occurrence dans le contrat |
| A-AM1-48 | in-force | rotation de CA-PQ par double signature | l.941-943 ; ROTATION-CERTIFICATS.md non lu |
| A-AM1-70 | in-force | révocation de certificat non instantanée sans canal de fraîcheur | l.1012-1017 |
| A-AM2-18 | in-force | distribution des transitions de certificat par la route interne du tunnel | l.1081-1086 ; C-15.4-17 dit seulement « distribuée et synchronisée » |
| A-V4-17 | unclear | ACK de commit 5 s | voir V-09 |
| A-V4-20, -22, -25 | unclear | activation par `key_negotiation_port`, échec de démarrage sans TPM, port non déplacé au hot-reload | l.115, 118-119, 127-129 |
| A-V4-104, -123, -125, -133, -134 | unclear | `/var/lib/helios`, compromission de la CA, analyse de trafic, écran Profils, dépendance de test | l.577, 617-619, 622-623, 668-671, 675-681 |

## 6. Règles du contrat au-delà de l'ADR (borné aux thèmes des amendements)

Détail complet dans `decisions.yaml`, section `contract_beyond_adr` (B-01 à B-28 : clauses, ce que le contrat ajoute, pourquoi cela compte, ligne de l'ADR). Les clauses ont été choisies sur leur `summary` et leurs `lines` (existence des ids contrôlée par le script) ; les lignes n'ont pas été rouvertes une à une pour B-01 à B-28 (§13). Recherche non exhaustive sur le reste du contrat.

| Thème | Items | Contenu (résumé) |
| --- | --- | --- |
| anti-rejeu par challenge | B-01 à B-03 | 45 s, un challenge par connexion, second `challenge_request` fermant ; résolution de l'empreinte TLS avant challenge ; ciblage signé de la gateway |
| corrections de la revue amont | B-04 à B-06, B-10 à B-12, B-25 à B-28 | engagement HMAC ; bornes de `confirmation_timeout_secs` ; trois codes d'erreur ; états et priorités du slot ; point de non-retour et ordre des huit opérations au commit ; repos de 10 s ; classification des profils ; contrôles FIPS ; réparation après redémarrage ; admission toujours en `ml_kem` |
| fermeture de QUIC et vivacité | B-07 à B-09 | idle timeout 50 s, fenêtres 196620 ; keep-alive 25 s ; point de départ du silence, reçu `ml_kem` |
| libération dans le tunnel | B-13, B-14 | statuts HTTP et corps 32 Kio ; désinstallation de profil, déconnexion pendant `preparing` |
| renouvellement | B-15 à B-18 | handshake forcé par retrait-réinscription ; calendrier 1, 2, 4, 8, 15 min et action manuelle ; compteur `rx_bytes + tx_bytes` ; budget par identité, idle de 50 s |
| ML-DSA-87 | B-19 à B-21 | contexte externe `ctx` et préfixe interne ; contrôles du certificat (825 jours) ; pipeline d'aléa |
| enrôlement | B-22 à B-24 | fenêtre 24 h, registre `0600` ; preuve HMAC et ordre de traitement ; quatre étapes d'import |

## 7. Tensions internes à l'ADR (sans lien direct avec le contrat)

1. **Renouvellement : 21 h 36 contre 80 %.** A-AM1-38 (l.919-920) contre A-AM3-02 (l.1094-1096). Statut : A-AM1-38 `superseded` par A-AM3-02, par la règle « le plus récent fait foi » (l.11) ; l'amendement du 9 octobre ne cite pas l.920. Contrat : 80 %, « 90 % avant l'amendement du 2026-10-09 » (C-12.3-10).
2. **Keep-alive : « configuré » contre « posé par la gateway ».** A-AM1-10 (l.795-796) et A-AM1-59 (l.970-976). Le contrat suit le second.
3. **Cycle des certificats implémenté ou non.** A-AM1-49 (l.946-948) contre A-V4-140 (l.709-713) : V-03.
4. **Essai bloquant.** A-AM1-61 (l.979-981) contre A-AM3-07 (l.1108-1110) : V-04.

## 8. Limites connues de l'ADR et §21 du contrat

| Limite de l'ADR | Id | Sort | Rapprochement §21 (l.3020-3116) |
| --- | --- | --- | --- |
| v4 : cache anti-rejeu borné et volatil (l.685) | A-V4-135 | remplacée (challenge) | disparue ; §17.2 l.2706 « impossible et non simplement improbable » |
| v4 : preuve WireGuard contrôlée par Orion (l.691) | A-V4-136 | remplacée (preuve bilatérale) | disparue ; C-13-91 |
| v4 : chute du lien sans reconnexion (l.696) | A-V4-137 | remplacée | renégociation à 150 s (C-12.5-13), limitée à trois tentatives |
| v4 : DPAPI non exercé en WSL2 (l.700) | A-V4-138 | `unclear` | subsiste : §21 l.3113-3116, §20.2 l.3008 ; l'erreur `UnsupportedPlatform` non trouvée |
| v4 : effets matériels non prouvés en WSL2 (l.705) | A-V4-139 | `unclear` | subsiste : §21 l.3113-3116 |
| v4 : cycle des certificats (l.709) | A-V4-140 | `unclear` | contrat l.3106 : implémenté (V-03) |
| v4 : catégories NIST hétérogènes (l.714) | A-V4-141 | remplacée (ML-DSA-87) | disparue ; C-04.4-01 |
| v4 : profil hérité reste servi (l.723) | A-V4-142 | `unclear` | reclassé en `classic` (§19 l.2792) |
| AM1 : détection à cinq minutes (l.968) | A-AM1-58 | en vigueur | §21 l.3026 |
| AM1 : keep-alive posé par la gateway (l.970) | A-AM1-59 | en vigueur | §21 l.3033 ; 25 s |
| AM1 : renouvellement non mesuré, essai bloquant (l.976) | A-AM1-60, -61 | en vigueur ; `unclear` | §21 l.3063 ; V-04 |
| AM1 : `release` best-effort (l.983) | A-AM1-62 | en vigueur | §21 l.3045 |
| AM1 : renouvellement interrompt le trafic (l.987) | A-AM1-63 | en vigueur | §21 l.3058 |
| AM1 : redémarrage coupe tous les tunnels (l.991) | A-AM1-64 | en vigueur | §21 l.3073 |
| AM1 : divergence du verdict (l.994) | A-AM1-65 | en vigueur | §21 l.3052 ; §17.3 l.2716 |
| AM1 : migration coupante (l.999) | A-AM1-66 | en vigueur | §21 l.3080 ; §18 |
| AM1 : confiance initiale humaine (l.1003) | A-AM1-67 | en vigueur | §21 l.3088 |
| AM1 : enrôlement, aller-retour et registre (l.1006) | A-AM1-68 | en vigueur | §21 l.3095 |
| AM1 : refus non constants en temps (l.1009) | A-AM1-69 | en vigueur | §21 l.3100 |
| AM1 : révocation non instantanée (l.1012) | A-AM1-70 | en vigueur | non trouvé dans §21 (§5) |

Limites ajoutées par le contrat seul dans §21 : « Le cycle complet des certificats est implémenté » (l.3106) et la liste §20.2 des essais sur machines cibles ; aucune limite de §21 n'est retirée par rapport à l'amendement, sauf la révocation de certificat (non retrouvée).

## 9. Modèle de menace de l'ADR et §17 du contrat

« Ce que la feature arrête » (ADR l.588-603, 14 lignes) face à §17.1 (l.2657-2688, 32 lignes) :

- **Reprises à l'identique** (même mécanisme) : récolte passive (A-V4-110 ; §17.1 l.2657), confusion de pair, flood source falsifiée, downgrade, pose partielle (l.2674), vol de blob DPAPI (l.2684, sans l'entropie applicative).
- **Modifiées** : substitution de `kpub` (ML-DSA-65 devient ML-DSA-87, l.2658-2659) ; flood par adresse réelle (« limites par IPv4/préfixe IPv6, identité et plafond global », l.2671) ; slot conservé pour un pair disparu (35 s devient 300 s, l.2678).
- **Retirées comme revendications** : rejeu immédiat par cache et nonces ; rejeu différé par horodatage (l.593-594) : remplacés par le challenge (l.2661) ; l'horodatage n'est plus « le mécanisme anti-rejeu » (§17.2 l.2695-2697). Aucune ligne §17.1 pour la perte d'un message et le client non admis (comportements en §11.4 et §3).
- **Ajoutées** (lignes en gras de §17.1, l.2661-2688) : rejeu vers une autre gateway, corrélation de sessions `static_psk`, recherche exhaustive du PSK statique, énumération des pairs par les erreurs, immobilisation par délai signé, état incohérent après commit, vieillissement, tunnel mort après redémarrage, retrait demandé par un autre pair, ancien retrait rejoué, et les quatre revendications d'enrôlement.

« Ce qu'elle n'arrête pas » (ADR l.607-625) face à §17.3 (l.2711-2727) : reprises (botnet et saturation, poste compromis, révocation par CRL/OCSP) ; **non retrouvées** : compromission de la CA opérateur (A-V4-123) et analyse de trafic (A-V4-125) ; **divergence** : DNS (V-02) ; **ajoutées par le contrat** : détection non immédiate (cinq minutes), divergence de verdict, interruption du renouvellement, refus non constants en temps. Question ouverte liée : Q-03, Q-04 (observables).

## 10. Dispositions `unclear`

55 entrées (53 dans le corps, 2 dans AM1). Raison : le corps est déclaré historique (l.9) mais la liste de l.953-959 ne couvre pas tout, et aucun amendement ne renverse ces points. Elles ne sont pas des exigences v5 prouvées par l'ADR ; le contrat les porte ou non (colonne `relation`).

- Porteur `same` (19) : trame, 64 Kio, délais 10, 15 s, champs inconnus, certificat client mTLS, empreinte PQ canonique, rattrapage, invariant anti-fuite, modèle de menace (lignes confusion de pair, client non admis, vol DPAPI, saturation), limites WSL2, révocation.
- Porteur `refined` (16) : délai de confirmation 45 s, activation (champ présent), profil hérité, sérialisation canonique, plancher par défaut à l'admission, « jamais dans l'autre sens », Credential Manager, `static_psk` non proposé, blob DPAPI, erreurs publiques, DPAPI en WSL2, alternatives 3 et 4.
- Porteur `diverges` (11) : A-V4-30, -59, -60, -61, -65, -68, -93, -106, -126 ; A-AM1-49, -61 (V-01, V-05, V-07, V-08, V-02, V-03, V-04).
- Porteur `absent` (9) : §5.

## 11. Sortie du script (`python3 formal/specification/audit/aud-02/check_decisions.py`, code de retour 0)

```text
decisions by part: {'A-V4': 146, 'A-AM1': 70, 'A-AM2': 18, 'A-AM3': 7}
status_v5: {'historical': 2, 'in-force': 143, 'superseded': 41, 'unclear': 55}
relation: {'absent': 14, 'diverges': 14, 'n/a': 43, 'refined': 41, 'same': 129}
coverage A-AM1 (l.748-1018): 183/230 non-blank lines covered
coverage A-AM2 (l.1019-1087): 55/59 non-blank lines covered
coverage A-AM3 (l.1088-1112): 20/21 non-blank lines covered
beyond-ADR items: 28; baseline fced071d; errors: 0
```

Les totaux du §2 (en vigueur, remplacées, historiques, incertaines) sont ceux de la sortie ci-dessus : 143, 41, 2, 55.

Plages des amendements sans décision (aucune de plus de 15 lignes ; 52 lignes sur 310). Titres : 748, 760, 808, 834, 861, 887, 951, 966, 1019, 1025, 1042, 1068, 1088. Raisonnement ou constat sans énoncé décidant : 762, 768-775, 782-788 (pourquoi la vivacité change de support, cause du redémarrage de heliosd portée par C-12.5-07 à -12), 810-814, 836-839, 849, 863-866, 876-879, 889-890 ; fins de phrase : 884, 904, 949. Relues une à une : aucune décision omise ; cinq entrées ont été ajoutées après un premier relevé (A-AM1-01, -02, -18 ; A-AM2-02, -03).

## 12. Auto-contrôle réellement exécuté

- **13 des 14 entrées `diverges`** rouvertes sur les deux textes (viewer jetable du scratchpad : lignes de l'ADR et lignes des clauses citées) ; la 14e (A-AM1-02, V-10) lue directement dans le préambule du contrat. **14 entrées `absent`** : relecture du texte de l'ADR et recherche par motifs dans le contrat entier (liste au §5).
- **40 entrées** tirées au hasard (graine 6031, `random.sample` sur les 213 entrées ni `diverges` ni `absent`) : A-AM1-40, A-AM1-62, A-V4-127, A-V4-144, A-AM1-07, A-AM2-01, A-AM1-18, A-V4-49, A-AM1-33, A-V4-108, A-AM2-06, A-V4-105, A-V4-89, A-V4-96, A-AM2-08, A-V4-87, A-V4-42, A-V4-36, A-AM1-46, A-V4-83, A-V4-99, A-V4-12, A-AM2-17, A-V4-109, A-AM1-11, A-V4-142, A-V4-24, A-V4-71, A-V4-85, A-AM1-55, A-V4-132, A-V4-141, A-V4-16, A-V4-145, A-AM1-69, A-V4-143, A-V4-54, A-AM1-65, A-V4-29, A-AM1-06. Relecture de l'ADR et du contrat aux lignes citées.
- Vérification mécanique complémentaire (hors script remis) : 30 citations entre « » des notes comparées au texte normalisé de l'ADR et du contrat.
- **Défauts corrigés** : (1) 30 citations entre guillemets qui n'étaient pas littérales, réécrites ; (2) trois renvois de lignes faux dans des notes (A-V4-61 `l.2278-2279`, A-V4-108 `l.2634`, A-V4-96 `l.113-115`) ; (3) douze plages de lignes `§21`, `§13` et `§16` recalées sur les paragraphes du contrat ; (4) V-05 : réserve ajoutée, l'ADR n'énonce pas son énumération comme un ordre ; (5) V-08 : contexte du passage « choix d'implémentation » ajouté ; (6) V-02 : date de la note du contrat ajoutée ; (7) A-AM1-48 : relation `absent` avec renvoi non vide, corrigée ; (8) B-02 : clause non pertinente retirée, thèmes de six items corrigés ; (9) V-10 découvert à la relecture du préambule du contrat ; (10) numérotation des ids portée à trois chiffres au-delà de 99 (146 entrées dans le corps).
- Test négatif du script : citation altérée et relation incohérente sur une copie : erreurs détectées, copie restaurée.

## 13. Ce qui n'a pas été fait

- ADR-001, ADR-002, ADR-008, `ROTATION-CERTIFICATS.md`, `TESTING.md`, contrat §16 (sauf le tableau), §20.1 et §20.2, `REVIEW-B03.md`, `REVIEW-B04a.md`, le catalogue d'obligations : non lus. Aucun Rust lu.
- Les clauses §1 à §15 ont été lues par leurs `summary` puis rouvertes aux `lines` pour les écarts et pour l'échantillon ; les autres entrées `same` et `refined` (170 au total) reposent sur le résumé de la clause et, pour 40, sur la relecture de l'échantillon. Les lignes des 28 règles `contract_beyond_adr` n'ont pas été rouvertes une à une.
- Le contexte de l'ADR (l.19-37) et les phrases purement explicatives des amendements ne sont pas des entrées ; leurs plages sont justifiées au §11.
- Aucune conclusion sur une obligation ou une propriété ; les rattachements `obligations` de l'index AUD-01 n'ont pas été utilisés.
- Non relu par un relecteur indépendant : verdict `ouverte`.
