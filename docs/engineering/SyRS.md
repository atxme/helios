# SyRS — Spécification des exigences système

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document dit ce
que le système **entier** doit garantir, sans désigner le logiciel qui le fait.
Il répond au besoin du [CONOPS](CONOPS.md) et est décliné dans le
[SRS](SRS.md).

## 1. Règles

- Une exigence système se constate de l'extérieur : un exploitant, un
  utilisateur ou un attaquant peut en observer le respect ou la violation.
- Chaque exigence logicielle a **un parent principal**, l'exigence qui la justifie
  d'abord. Elle peut **contribuer** à d'autres.
- Une exigence système est vérifiée quand trois conditions sont réunies : toutes
  les exigences logicielles portées ou contributives le sont, son essai de bout
  en bout au [VTP §5](VTP.md#5-vérification-des-exigences-système) est concluant,
  et aucun [écart](ECARTS.md) ouvert ne la contredit. Des composants conformes un
  par un ne suffisent pas.
- Une garantie non tenue aujourd'hui reste écrite telle qu'on la veut, avec son
  écart. On ne l'affaiblit pas pour la rendre vraie.

## 2. Hypothèses d'environnement

Si une hypothèse est fausse, les exigences qui en dépendent ne sont plus
garanties. Leur validité en production, et ce qui la vérifie, sont dans
[FORMAL-MAPPING §6](FORMAL-MAPPING.md#6-hypothèses).

| ID | Hypothèse |
| --- | --- |
| SYRS-ENV-01 | Le noyau, le firmware et l'hyperviseur éventuel de la gateway et du poste ne sont pas compromis. |
| SYRS-ENV-02 | Aucun attaquant n'a les droits root sur la gateway ni administrateur sur le poste. |
| SYRS-ENV-03 | WireGuard (noyau Linux, WireGuard-NT) respecte sa spécification, et mélange le PSK configuré dans chaque nouveau handshake. |
| SYRS-ENV-04 | ML-KEM-1024, ML-DSA-65, ML-DSA-87, Ed25519, X25519, HKDF, HMAC, SHA-2, BLAKE3 et AES-256-GCM tiennent leur niveau de sécurité annoncé. |
| SYRS-ENV-05 | Le générateur aléatoire fourni par AWS-LC et la source d'entropie de la plateforme sont sains, et leur état n'est pas dupliqué par un clone ou un instantané de la machine. |
| SYRS-ENV-06 | Le TPM 2.0 protège les clés non exportables, applique ses politiques PCR et ne fait jamais reculer un compteur NV. |
| SYRS-ENV-07 | Au moment d'une négociation, l'écart entre l'horloge du poste et celle de la gateway, délai de transmission compris, ne dépasse pas PAR-17. Sinon la connexion est refusée (SRS-NEG-011), sans perte de sécurité. |
| SYRS-ENV-08 | L'opérateur compare réellement les empreintes affichées par un canal indépendant. |
| SYRS-ENV-09 | Les clés FIDO2 de l'opérateur ne sont pas perdues toutes à la fois, et le poste de l'opérateur est sain pendant une cérémonie. |
| SYRS-ENV-10 | Le disque du poste et de la gateway est chiffré par le système (BitLocker, LUKS). |
| SYRS-ENV-11 | Une écriture que le système déclare synchronisée sur disque survit à un redémarrage et à une coupure de courant. |
| SYRS-ENV-12 | L'horloge qui compte la veille ne recule pas et ne s'arrête pas pendant que la machine fonctionne ou dort. |
| SYRS-ENV-13 | WireGuard rapporte exactement ses handshakes, ses compteurs et la réussite d'une écriture ; une date de handshake nouvelle vient d'un handshake réel. |
| SYRS-ENV-14 | Un PSK statique fourni par l'exploitant sort d'un générateur aléatoire cryptographique (V5 §9.1). |
| SYRS-ENV-15 | Seul `heliosd` modifie l'interface WireGuard de la gateway. |
| SYRS-ENV-16 | Les bibliothèques TLS 1.3 et QUIC respectent leur spécification. |

## 3. Modes et garanties

### 3.1 Gateway

Ce tableau borne SYS-07 et les exigences TUN et FW.

| Mode | Trafic des clients du tunnel | Relais du LAN | Filtrage Helios |
| --- | --- | --- | --- |
| démarrage, arrêt, `down` | bloqué | bloqué | garanti |
| `connecting` | bloqué | bloqué | garanti |
| `up` | selon la politique déclarée | selon la politique et les contournements déclarés | garanti |
| `failed` | bloqué | bloqué | garanti |
| `captive_portal` | bloqué | HTTP et HTTPS seulement ; vers le portail, ou vers toute adresse si celle du portail est inconnue | garanti |
| maintenance sans pare-feu | **non garanti** | **non garanti** | **aucun** : dérogation choisie et visible |
| `--dev` | simulé | simulé | aucun : ne sert jamais du trafic réel |

L'accès d'administration hors bande et le port de négociation restent ouverts
dans tous les modes filtrés.

### 3.2 Poste

Ce tableau borne SYS-12, pour un profil Helios. « Trafic du poste » : les flux que le
profil destine au tunnel (`AllowedIPs`), donc tout le trafic en tunnel complet. Les
autres flux sortent normalement dans toutes les phases. « Protégé » : le trafic passe
par le tunnel ou est jeté, jamais envoyé en clair.

| Phase | Adaptateur | Trafic du poste | État |
| --- | --- | --- | --- |
| avant connexion | absent | en clair, sans promesse | `down` |
| première négociation | absent | **en clair** (ECA-37) | `connecting` |
| connexion demandée puis échouée | retiré, ou jamais monté | en clair, par choix, une fois l'échec affiché ; aujourd'hui **coupé** si l'échec suit la pose du PSK (ECA-43) | `failed` |
| PSK posé, attente du handshake | présent | protégé | `connecting` |
| handshake pas encore obtenu, nouvel essai | présent | protégé, donc coupé | `connecting` |
| tunnel établi | présent | protégé | `up` |
| tunnel établi puis perdu, reprise automatique | conservé, même après son échec | protégé, donc coupé | `connecting`, puis `failed` après PAR-20 essais |
| renouvellement | conservé | protégé | `up` |
| changement de profil | l'ancien reste jusqu'au nouveau | protégé | `connecting` |
| déconnexion voulue | retiré | en clair, par choix | `down` |
| verrouillage d'un profil `nomade` | retiré | en clair, par choix (SRS-ORI-014) | `down` |
| moteur ou interface arrêtés brutalement | retiré | en clair, par choix (SRS-ORI-023) | aucun affichage |

Un profil WireGuard ordinaire monte son adaptateur dès la connexion : la ligne
« première négociation » ne le concerne pas.

## 4. Exigences système

Le préfixe `SRS-` est omis dans les deux dernières colonnes.

| ID | Exigence | Constat attendu | Portée par | Contribuent aussi |
| --- | --- | --- | --- | --- |
| SYS-01 | **Confidentialité durable.** Le trafic entre un poste et la gateway doit rester confidentiel et intègre, même face à un adversaire qui l'enregistre et dispose plus tard d'un ordinateur quantique. | Une capture complète du trafic public, clés privées WireGuard comprises, ne donne aucun contenu en `ml_kem`. En `static_psk`, la garantie dépend du secret du PSK. | NEG-001, NEG-009, NEG-010, NEG-017, NEG-018, NEG-036, NEG-044 à NEG-047, NEG-049, NEG-050 | PSK-002, PSK-003, PSK-013, PSK-045, PSK-053, SEC-015 |
| SYS-02 | **Authentification mutuelle.** Chaque extrémité doit prouver son identité par une signature post-quantique avant qu'une clé de session soit utilisée. | Un imposteur d'un côté ou de l'autre n'obtient aucun commit. | NEG-002 à NEG-006, NEG-011, NEG-012, NEG-021 à NEG-024, NEG-027 à NEG-029, NEG-034, NEG-035, NEG-037, NEG-039 à NEG-043, PKI-056, PKI-057, PSK-068 | ADM-001, PKI-006, PKI-010, PKI-026, PSK-006 |
| SYS-03 | **Pas de baisse de protection.** Le niveau de protection d'un poste ne doit jamais baisser sans une décision locale de l'exploitant. | Après une session `ml_kem`, aucune action à distance ne permet d'ouvrir une session `static_psk`. | ADM-003, ADM-018, NEG-007, NEG-008, NEG-038, ORI-009, ORI-018, PSK-007, PSK-008, SEC-015 | ADM-022, NEG-026, PSK-041 |
| SYS-04 | **Clé de session bornée.** Une clé de session négociée ne doit servir ni plus de PAR-55 ni plus de PAR-56. | Renouvellement impossible, la clé est retirée à PAR-08 ou PAR-09 et ne sert plus une fois le plafond atteint, même si son retrait est refusé. Sur la gateway Linux ; tant que `heliosd` fonctionne. Les PSK statiques sont hors du champ. | ADM-004, ADM-024, PSK-013 à PSK-021, PSK-028 à PSK-030, PSK-032 à PSK-034, PSK-036 à PSK-040, PSK-045 à PSK-049, PSK-052 à PSK-055, PSK-058, PSK-063, PSK-066 | PSK-012, TUN-010 |
| SYS-05 | **Interruption sans dégât.** Une négociation interrompue à n'importe quel moment doit laisser le poste capable de se reconnecter. | Coupure injectée à chaque étape : la gateway garde l'ancien état ou le nouveau, jamais un mélange, et une nouvelle connexion aboutit après PAR-19. | ADM-017, NEG-019, NEG-026, NEG-032, PSK-001 à PSK-006, PSK-009 à PSK-011, PSK-022 à PSK-027, PSK-031, PSK-035, PSK-041 à PSK-044, PSK-050, PSK-051, PSK-056, PSK-057, SEC-014, SEC-016, SEC-017, SEC-022, PSK-059 à PSK-062, PSK-064, PSK-065, PSK-067 | ADM-015, ADM-016, PSK-052 |
| SYS-06 | **Port public sous attaque.** Le port public doit continuer à servir les postes admis pendant une attaque par des sources isolées. | Des sources au-delà de leur quota sont refusées et un poste admis se connecte encore. Charge et taux de réussite à fixer : PERF-17. | NEG-013 à NEG-016, NEG-020, NEG-025, NEG-030, NEG-031, NEG-033, NEG-051, NEG-052 | PKI-023, PKI-040 |
| SYS-07 | **Blocage hors tunnel.** La gateway ne doit relayer aucun trafic de client hors de l'état `up`. | Conforme au tableau du §3.1, au démarrage, à l'arrêt et en panne. Exceptions : les lignes « portail captif » et « maintenance » de ce tableau. | FW-012, TUN-001 à TUN-009, TUN-015 à TUN-018, TUN-021 | FW-002, FW-021, FW-023, FW-026, TPM-002, TPM-009 |
| SYS-08 | **Flux déclarés.** Seuls les flux déclarés par l'exploitant doivent traverser la gateway, l'atteindre ou en sortir. | Un balayage depuis le tunnel, le LAN et un WAN ne trouve que les ouvertures de la configuration. | FW-001 à FW-004, FW-006 à FW-011, FW-013 à FW-016, FW-018 à FW-027 | FW-012, NET-010, NET-014 |
| SYS-09 | **Refus sans perturbation.** La gateway doit refuser une configuration invalide sans modifier la configuration active. | Les tunnels montés et les règles en vigueur sont inchangés après le refus. | API-009, TUN-010 à TUN-014, TUN-020, TUN-022, SEC-023, SEC-024 | FW-002, FW-021, TUN-019 |
| SYS-10 | **Accès de secours.** L'exploitant doit garder un accès d'administration à la gateway quel que soit l'état du tunnel. | SSH aboutit par une interface hors bande déclarée dans les cinq états. Sans interface déclarée, il reste la console. | FW-005, FW-017 | API-008, FW-028 |
| SYS-11 | **Adresse stable.** Chaque poste doit avoir une adresse de tunnel unique et stable. | L'adresse est la même après reconnexion, redémarrage et réadmission sous la même identité. | NET-001 à NET-011, NET-014 à NET-017, NET-020 | — |
| SYS-12 | **Pas de fuite du poste.** Un poste ne doit pas envoyer hors du tunnel un flux que son profil y destine, tant qu'une connexion est demandée. | Une capture sur l'interface physique ne montre aucun de ces flux. Les flux que le profil laisse dehors ne sont jamais bloqués. En tunnel complet, tout le trafic est donc bloqué pendant la connexion. La demande prend fin à la déconnexion voulue, ou quand Orion affiche l'échec d'une connexion que l'utilisateur a demandée, ou quand Orion s'arrête : le poste retrouve alors son accès normal. **Non tenue** pendant la première négociation (ECA-37). Détail par phase : §3.2. Un profil `nomade` se ferme aussi sur SRS-ORI-014. | NET-012, NET-013, NET-019, ORI-001 à ORI-004, ORI-011, ORI-012, ORI-020, ORI-021, ORI-023 à ORI-026 | FW-008, ORI-014, PSK-018, PSK-050 |
| SYS-13 | **Profil ordinaire.** Orion doit accepter un profil WireGuard ordinaire sans lui prêter les garanties d'Helios. | L'interface distingue les deux types et n'annonce pas de protection post-quantique pour le premier. | ORI-008, ORI-010, ORI-013, ORI-019 | — |
| SYS-14 | **Admission décidée.** Un poste ne doit être admis que par une décision de l'opérateur. | Aucun échange réseau ne crée d'admission sans invitation signée ou commande locale ; aucune clé privée de poste ne quitte ce poste. | ADM-001, ADM-002, ADM-005, ADM-007 à ADM-013, ADM-022, ADM-023, ADM-025 à ADM-030, ADM-035 à ADM-039, ADM-042 | ADM-003, ADM-006, PKI-003, PKI-018, PSK-010, PSK-044 |
| SYS-15 | **Retrait d'un poste.** Le retrait de l'admission d'un poste doit couper son trafic sans redémarrer la gateway. | Un flux continu du poste s'arrête, et ne reprend ni après une reconnexion ni après un redémarrage. Délai maximal à fixer : PERF-12. | ADM-006, ADM-014 à ADM-016, ADM-019 à ADM-021, ADM-031, ADM-033, ADM-034, ADM-040, ADM-041 | ADM-017, API-004, PSK-010, PSK-044, SEC-014, SEC-022 |
| SYS-16 | **Identités entretenues.** L'identité d'un poste en service doit se renouveler sans geste. | Un poste connecté régulièrement ne voit jamais son certificat expirer. Une identité expirée se récupère avec l'accord de l'opérateur. | PKI-005 à PKI-013, PKI-036, PKI-038, PKI-053, PKI-054, PKI-060 | PKI-048 |
| SYS-17 | **Autorités protégées.** Les clés d'autorité ne doivent être utilisables que hors de la gateway et avec une clé matérielle. | Le contrôle complet de la gateway et d'Astra ne permet pas de signer sous `CA-PQ`. | PKI-001, PKI-002, PKI-018 à PKI-020, PKI-039, PKI-041, PKI-045, PKI-046 | SEC-001 |
| SYS-18 | **Autorité remplaçable.** Une autorité ou l'identité de la gateway doit pouvoir être remplacée sans réenrôler les postes. | Un poste connecté au moins une fois pendant le recouvrement se connecte encore après. | OPS-008, PKI-014 à PKI-016, PKI-025, PKI-026, PKI-030 à PKI-034, PKI-037, PKI-042, PKI-048, PKI-050, PKI-052, PKI-055, PKI-058 | — |
| SYS-19 | **Astra non critique.** La compromission ou l'arrêt d'Astra ne doit permettre ni d'admettre un nouveau poste ni de couper un tunnel monté. | Astra arrêtée : les tunnels tiennent. Astra compromise : au pire, renouveler des postes déjà admis jusqu'à la fin de sa délégation. | PKI-003, PKI-004, PKI-021 à PKI-024, PKI-027, PKI-040, PKI-047, PKI-049, SEC-012, SEC-013, SEC-021, PKI-059 | PKI-020, PKI-046 |
| SYS-20 | **Secrets liés au matériel.** Un secret persistant doit être inutilisable hors de la machine ou de la clé matérielle qui le protège. | Une copie du disque ne permet pas de se faire passer pour la gateway ou un poste. Exception : les clés de service et de canal d'Astra, en fichiers `0600` (SRS-SEC-013). | PSK-012, SEC-001 à SEC-006, SEC-010, SEC-019 | PKI-002, SEC-012, SEC-013, TPM-001, TPM-010 |
| SYS-21 | **Secrets non exposés.** Aucun secret ne doit être lisible dans une interface, un journal, un vidage mémoire ou un fichier ouvert à un tiers. | Une recherche des secrets connus dans ces sorties ne trouve rien. | ORI-007, SEC-007 à SEC-009, SEC-011, SEC-018, SEC-020 | ADM-025, NEG-010, OPS-003, PKI-023 |
| SYS-22 | **Poste partagé.** Sur le poste, un programme sans privilège ne doit pas atteindre les secrets d'Orion. | Un programme du même compte utilisateur ne lit ni le coffre ni une clé par le canal du moteur. Windows seulement. | ORI-005, ORI-006, ORI-014 à ORI-017, ORI-022 | ORI-007, SEC-004, SEC-006 |
| SYS-23 | **Machine attendue.** Les secrets de la gateway ne doivent s'ouvrir que sur la machine et la chaîne de démarrage attendues. | Le même disque dans une autre machine, ou un autre chargeur de démarrage, laisse les secrets fermés. | TPM-001, TPM-002, TPM-006 à TPM-009, TPM-015 à TPM-018 | SEC-010 |
| SYS-24 | **Récupération autorisée.** Une gateway dont la mesure a changé ne doit être récupérable que par une autorisation signée, propre à cette machine et utilisable une fois. | La même autorisation rejouée, ou présentée ailleurs, est refusée. | TPM-003 à TPM-005, TPM-010 à TPM-014 | — |
| SYS-25 | **Livraison authentique.** La gateway ne doit installer que des artefacts authentiques, complets et destinés à elle. | Un lot modifié d'un octet, d'un autre canal ou d'une autre architecture n'est pas installé. | UPD-001 à UPD-003, UPD-005, UPD-006, UPD-008, UPD-010, UPD-011, UPD-013, UPD-015, UPD-017 à UPD-019 | TPM-003, TPM-012 |
| SYS-26 | **Mise à jour réversible.** Une mise à jour qui échoue doit laisser la version précédente en service. | Une version qui ne se déclare pas prête en PAR-46 est remplacée par l'ancienne. Indisponibilité maximale à fixer : PERF-13, PERF-14. | UPD-004, UPD-007, UPD-009, UPD-016 | TUN-009, UPD-005 |
| SYS-27 | **Origine vérifiable.** Un tiers doit pouvoir vérifier l'origine de ce qui est livré. | À partir du dépôt et des clés publiques, il reconstruit le lot de la gateway et vérifie les signatures. Orion : signature seulement (SDD-LIM-09). | UPD-012, UPD-014, UPD-020 | — |
| SYS-28 | **Administration réservée.** Seul un administrateur identifié doit pouvoir lire ou modifier la gateway. | Un pair ordinaire, un inconnu et un site web ouvert chez un administrateur n'obtiennent rien. | API-001 à API-008, API-010 à API-012 | ADM-005, FW-004, NET-010 |
| SYS-29 | **Privilèges limités.** Chaque service ne doit disposer que des privilèges listés à l'ICD §2.1. | Les privilèges constatés sur le service en marche sont exactement ceux de la liste. | OPS-004, OPS-005 | — |
| SYS-30 | **État connu.** L'exploitant doit pouvoir connaître l'état du système, ses modes dégradés et la cause d'un refus. | Pour chaque mode dégradé et chaque refus provoqué, l'état ou le journal en donne la raison. | ADM-032, FW-028, NET-018, OPS-001 à OPS-003, OPS-006, OPS-007, OPS-009 à OPS-014, TUN-019, NEG-048 | NEG-032, OPS-008, ORI-003, ORI-021 |
| SYS-31 | **Identité révoquée.** Une identité révoquée ne doit plus pouvoir ouvrir ni renouveler une session. | Toute négociation est refusée dès l'enregistrement de la révocation. Un tunnel déjà monté n'est **pas** coupé par la révocation : il faut aussi retirer le poste (SYS-15). | PKI-017, PKI-028, PKI-029, PKI-035, PKI-043, PKI-044, PKI-051, PKI-061 à PKI-063 | ADM-034, PKI-003, PKI-009, PKI-010, PSK-006 |
| SYS-31 | **Identité révoquée.** Une identité révoquée ne doit plus pouvoir ouvrir ni renouveler une session. | Toute négociation est refusée dès l'enregistrement de la révocation. Un tunnel déjà monté n'est **pas** coupé par la révocation : il faut aussi retirer le poste (SYS-15). | PKI-017, PKI-028, PKI-029, PKI-035, PKI-043, PKI-044, PKI-051, PKI-061, PKI-062, PKI-064 | ADM-034, PKI-003, PKI-009, PKI-010, PSK-006 |
| SYS-32 | **Débit utile.** Le système doit permettre à un poste connecté seul d'atteindre le débit utile de PERF-07 dans chaque sens. | Mesuré dans les conditions de PERF-07, à travers le relais et le NAT de la gateway. Jamais mesuré à ce jour. | — | — |

## 5. Contraintes

| ID | Contrainte | Origine |
| --- | --- | --- |
| SYS-CON-01 | Le tunnel utilise WireGuard sans modification du protocole. | [ADR-001](../adr/ADR-001-WIREGUARD.md) |
| SYS-CON-02 | La gateway fonctionne sous Linux, avec un TPM 2.0 en production. | [ADR-006](../adr/ADR-006-SECRETS-AU-REPOS.md) |
| SYS-CON-03 | La bibliothèque cryptographique se compile avec un compilateur C seul, sans CMake ni Go ; la variante FIPS est donc exclue. | [ADR-001](../adr/ADR-001-WIREGUARD.md) |
| SYS-CON-04 | Un seul binaire est livré sur un poste. | règle du 24 octobre 2026, [ROADMAP](../ROADMAP.md) F14 |
| SYS-CON-05 | Aucune clé privée éditeur n'est confiée à une CI hébergée. | [ADR-004](../adr/ADR-004-CHAINE-DE-LIVRAISON.md) |

## 6. Valeurs à fixer par le responsable

Ces grandeurs changent le service rendu. Aucune n'est inventée ici : la liste, les
valeurs de conception connues et les mesures à faire sont dans
[PERF §2](PERF.md#2-objectifs). Tant qu'elles manquent, SYS-06, SYS-15 et SYS-26 ne
peuvent être vérifiées qu'en partie.
