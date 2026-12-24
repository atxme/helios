# SyRS — Spécification des exigences système

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document dit ce
que le système **entier** doit garantir, sans désigner le logiciel qui le fait.
Il répond au besoin du [CONOPS](CONOPS.md) et est décliné dans le
[SRS](SRS.md).

## 1. Règles

- Une exigence système se lit depuis l'extérieur : un exploitant ou un attaquant
  doit pouvoir en constater le respect ou la violation.
- Elle est satisfaite quand **toutes** les exigences logicielles de sa ligne le
  sont, sous les hypothèses du §2.
- Chaque exigence du SRS est rattachée à une seule exigence système : celle qui
  la justifie en premier.

## 2. Hypothèses d'environnement

Si une hypothèse est fausse, les exigences qui en dépendent ne sont plus
garanties.

| ID | Hypothèse |
| --- | --- |
| SYRS-ENV-01 | Le noyau, le firmware et l'hyperviseur éventuel de la gateway et du poste ne sont pas compromis. |
| SYRS-ENV-02 | Aucun attaquant n'a les droits root sur la gateway ni administrateur sur le poste. |
| SYRS-ENV-03 | WireGuard (noyau Linux, WireGuard-NT) respecte sa spécification, et mélange le PSK configuré dans chaque nouveau handshake. |
| SYRS-ENV-04 | ML-KEM-1024, ML-DSA-65, ML-DSA-87, Ed25519, X25519, HKDF, HMAC, SHA-2, BLAKE3 et AES-256-GCM tiennent leur niveau de sécurité annoncé. |
| SYRS-ENV-05 | Le générateur aléatoire fourni par AWS-LC et la source d'entropie de la plateforme sont sains. |
| SYRS-ENV-06 | Le TPM 2.0 protège les clés non exportables, applique ses politiques PCR et ne fait jamais reculer un compteur NV. |
| SYRS-ENV-07 | Les horloges du poste et de la gateway sont exactes à PAR-17 près au moment d'une négociation. |
| SYRS-ENV-08 | L'opérateur compare réellement les empreintes affichées par un canal indépendant. |
| SYRS-ENV-09 | Les clés FIDO2 de l'opérateur ne sont pas perdues toutes à la fois, et le poste de l'opérateur est sain pendant une cérémonie. |
| SYRS-ENV-10 | Le disque du poste et de la gateway est chiffré par le système (BitLocker, LUKS). |

## 3. Exigences système

Dans la dernière colonne, le préfixe `SRS-` est omis.

| ID | Exigence | Déclinée par |
| --- | --- | --- |
| SYS-01 | Le trafic entre un poste et la gateway doit rester confidentiel et intègre, y compris face à un adversaire qui l'enregistre et dispose plus tard d'un ordinateur quantique. | NEG-001, NEG-009, NEG-010, NEG-017, NEG-018 |
| SYS-02 | La gateway et le poste doivent s'authentifier mutuellement par une signature post-quantique avant d'utiliser une clé. | NEG-002 à NEG-006, NEG-011, NEG-012, NEG-021 à NEG-024 |
| SYS-03 | Le niveau de protection d'un poste ne doit jamais baisser sans une décision locale de l'exploitant. | NEG-007, NEG-008, PSK-007, PSK-008, ADM-003, ADM-018, ORI-009, SEC-015 |
| SYS-04 | Une clé de session doit avoir une durée et un volume bornés, être renouvelée sans geste et être retirée quand elle ne sert plus. | PSK-013 à PSK-021, PSK-028 à PSK-030, PSK-032 à PSK-034, PSK-036 à PSK-040, ADM-004 |
| SYS-05 | Une négociation interrompue à n'importe quel moment doit laisser la gateway dans un état cohérent et le poste capable de se reconnecter. | PSK-001 à PSK-006, PSK-009 à PSK-011, PSK-022 à PSK-027, PSK-031, PSK-035, PSK-041, PSK-042, NEG-019, NEG-026, ADM-017, SEC-014, SEC-016, SEC-017 |
| SYS-06 | Le port public doit résister à la saturation par des sources isolées et ne rien révéler des postes admis. | NEG-013 à NEG-016, NEG-020, NEG-025 |
| SYS-07 | La gateway ne doit relayer aucun trafic tant que le tunnel n'est pas établi, y compris au démarrage, à l'arrêt et en panne. | TUN-001 à TUN-009, TUN-015, FW-012 |
| SYS-08 | Seuls les flux déclarés par l'exploitant doivent traverser la gateway, l'atteindre ou en sortir. | FW-001 à FW-004, FW-006 à FW-011, FW-013 à FW-016, FW-018 à FW-020 |
| SYS-09 | Une configuration invalide doit être refusée en entier sans perturber celle qui tourne. | TUN-010 à TUN-014, API-009 |
| SYS-10 | L'exploitant doit garder un accès de secours à la gateway quel que soit l'état du tunnel. | FW-005, FW-017 |
| SYS-11 | Chaque poste doit avoir une adresse de tunnel unique et stable. | NET-001 à NET-011, NET-014 à NET-017 |
| SYS-12 | Un poste en tunnel complet ne doit pas envoyer de trafic hors du tunnel tant que l'utilisateur ne s'est pas déconnecté. | ORI-001 à ORI-004, NET-012, NET-013, ORI-011, ORI-012 |
| SYS-13 | Orion doit aussi accepter un profil WireGuard ordinaire sans lui prêter les garanties d'Helios. | ORI-008, ORI-010, ORI-013 |
| SYS-14 | Un poste ne doit être admis que par une décision de l'opérateur, et ses clés privées ne doivent jamais le quitter. | ADM-001, ADM-002, ADM-005, ADM-007 à ADM-013 |
| SYS-15 | Le retrait d'un poste ou d'une identité doit prendre effet immédiatement. | ADM-006, ADM-014 à ADM-016, ADM-019 à ADM-021, PKI-010, PKI-017, PKI-028, PKI-029, PKI-035 |
| SYS-16 | Les identités des postes doivent se renouveler sans geste, et une identité expirée doit pouvoir être récupérée sous contrôle de l'opérateur. | PKI-005 à PKI-009, PKI-011 à PKI-013, PKI-036, PKI-038 |
| SYS-17 | Les clés d'autorité doivent rester hors de la gateway et n'être utilisables qu'avec une clé matérielle. | PKI-001, PKI-002, PKI-018 à PKI-020, PKI-039 |
| SYS-18 | Une autorité ou l'identité de la gateway doit pouvoir être remplacée sans réenrôler les postes. | PKI-014 à PKI-016, PKI-025, PKI-026, PKI-030 à PKI-034, PKI-037, OPS-008 |
| SYS-19 | La compromission ou l'arrêt d'Astra ne doit permettre ni d'admettre un nouveau poste ni de couper un tunnel monté. | PKI-003, PKI-004, PKI-021 à PKI-024, PKI-027, PKI-040, SEC-012, SEC-013 |
| SYS-20 | Les secrets persistants doivent être inutilisables hors de la machine ou de la clé matérielle qui les protège. | PSK-012, SEC-001 à SEC-006, SEC-010 |
| SYS-21 | Aucun secret ne doit être exposé par une interface, un journal, un vidage mémoire ou un fichier lisible par un tiers. | SEC-007 à SEC-009, SEC-011, SEC-018, ORI-007 |
| SYS-22 | Sur le poste, un programme sans privilège ne doit pas atteindre les secrets d'Orion. | ORI-005, ORI-006, ORI-014 à ORI-016 |
| SYS-23 | Les secrets de la gateway ne doivent s'ouvrir que sur la machine et la chaîne de démarrage attendues. | TPM-001, TPM-002, TPM-006 à TPM-009 |
| SYS-24 | Une gateway dont la mesure a changé doit être récupérable, mais seulement par une autorisation signée, propre à la machine et utilisable une fois. | TPM-003 à TPM-005, TPM-010, TPM-011 |
| SYS-25 | La gateway ne doit installer que des artefacts authentiques, complets et destinés à elle. | UPD-001 à UPD-003, UPD-005, UPD-006, UPD-008, UPD-010, UPD-011, UPD-013 |
| SYS-26 | Une mise à jour ne doit ni ramener une version antérieure ni laisser la gateway hors service. | UPD-004, UPD-007, UPD-009 |
| SYS-27 | Un tiers doit pouvoir vérifier l'origine de ce qui est livré. | UPD-012, UPD-014 |
| SYS-28 | Seul un administrateur identifié doit pouvoir lire ou modifier la gateway. | API-001 à API-008, API-010, API-011 |
| SYS-29 | Chaque service ne doit disposer que des privilèges dont il a besoin. | OPS-004, OPS-005 |
| SYS-30 | L'exploitant doit pouvoir connaître l'état du système, ses modes dégradés, la cause d'un refus et le débit du tunnel. | OPS-001 à OPS-003, OPS-006, OPS-007 |

## 4. Contraintes

| ID | Contrainte | Origine |
| --- | --- | --- |
| SYS-CON-01 | Le tunnel utilise WireGuard sans modification du protocole. | [ADR-001](../adr/ADR-001-WIREGUARD.md) |
| SYS-CON-02 | La gateway fonctionne sous Linux, avec un TPM 2.0 en production. | [ADR-006](../adr/ADR-006-SECRETS-AU-REPOS.md) |
| SYS-CON-03 | La bibliothèque cryptographique se compile avec un compilateur C seul, sans CMake ni Go ; la variante FIPS est donc exclue. | [ADR-001](../adr/ADR-001-WIREGUARD.md) |
| SYS-CON-04 | Un seul binaire est livré sur un poste. | règle du 24 octobre 2026, [ROADMAP](../ROADMAP.md) F14 |
| SYS-CON-05 | Aucune clé privée éditeur n'est confiée à une CI hébergée. | [ADR-004](../adr/ADR-004-CHAINE-DE-LIVRAISON.md) |

## 5. Performances

Aucune exigence de débit, de latence ou de nombre de postes n'est fixée. Les
seuils connus et ce qui manque pour en fixer sont dans
[PERF](PERF.md#2-objectifs-connus).
