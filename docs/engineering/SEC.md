# SEC — Analyse de sécurité

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document dit ce
qu'il faut protéger, contre qui, par quoi, et **ce qui reste exposé**. Les
hypothèses sont au [SyRS §2](SyRS.md#2-hypothèses-denvironnement), les
mécanismes cryptographiques dans [CRYPTO-SPEC](CRYPTO-SPEC.md), les frontières
de confiance en SAD-CTX-02.

## 1. Biens à protéger

| ID | Bien | Besoin |
| --- | --- | --- |
| SEC-BIEN-01 | contenu du trafic relayé | confidentialité dans la durée, intégrité |
| SEC-BIEN-02 | clés privées WireGuard, TLS et ML-DSA-87 | confidentialité |
| SEC-BIEN-03 | PSK négociés et statiques | confidentialité, fraîcheur |
| SEC-BIEN-04 | table des pairs admis et drapeaux d'administration | intégrité |
| SEC-BIEN-05 | politique de pare-feu appliquée | intégrité, disponibilité |
| SEC-BIEN-06 | autorités `CA-PQ` et `CA-TLS` | confidentialité, intégrité |
| SEC-BIEN-07 | clés éditeur et trousseau public compilé | confidentialité, intégrité |
| SEC-BIEN-08 | code exécuté sur la gateway et sur le poste | intégrité, non-régression de version |
| SEC-BIEN-09 | générations, époques, planchers et compteurs | intégrité, monotonie |

## 2. Adversaires considérés

| ID | Adversaire | Capacités |
| --- | --- | --- |
| SEC-ADV-01 | observateur du réseau | enregistre tout, disposera un jour d'un ordinateur quantique |
| SEC-ADV-02 | attaquant actif du réseau | intercepte, modifie, rejoue, retient et injecte des paquets, falsifie des sources |
| SEC-ADV-03 | saturateur | envoie de nombreuses demandes depuis des adresses réelles ou falsifiées |
| SEC-ADV-04 | pair admis malveillant | possède une identité valide et un tunnel monté |
| SEC-ADV-05 | voleur d'identité partielle | détient les clés TLS et ML-DSA-87 d'un pair, mais pas sa clé WireGuard |
| SEC-ADV-06 | voleur de support | lit ou remplace un disque ou une sauvegarde, machine éteinte |
| SEC-ADV-07 | programme local non élevé | s'exécute sous le compte de l'utilisateur ou un autre compte |
| SEC-ADV-08 | distributeur malveillant | contrôle le canal de livraison d'un artefact ou d'un document |
| SEC-ADV-09 | site web hostile | pilote le navigateur d'un pair administrateur |
| SEC-ADV-10 | service compromis dans le conteneur Astra | exécute du code sans sortir du conteneur |

## 3. Menaces non couvertes

Elles sont écartées volontairement ; aucune exigence ne prétend les traiter.

- Saturation du lien réseau, ou attaque depuis un très grand nombre d'adresses
  réelles.
- Contrôle de root sur la gateway, de l'administrateur sur le poste, ou du
  noyau de l'un des deux.
- Restauration hors ligne simultanée de **tous** les fichiers d'un poste à un
  état antérieur : le chiffrement authentifie, il ne date pas.
- Lecture du secret pendant une fenêtre de mise à jour TPM ouverte, par un
  attaquant présent physiquement avec un autre système signé Secure Boot.
- Gel de l'information par une gateway compromise : elle peut taire une
  révocation jusqu'à l'échéance du certificat.
- Compromission du poste de l'opérateur pendant que le coffre d'autorité est
  ouvert.

## 4. Surfaces d'attaque

| Surface | Atteignable par | Protégée par |
| --- | --- | --- |
| port WireGuard | tout Internet | WireGuard : silence face à une clé inconnue |
| port de négociation | tout Internet | SDD-MEC-08, TLS mutuel, ML-DSA-87 |
| guichet d'enrôlement | tout Internet, si un domaine de confiance existe | signature `CA-PQ` de l'admission et du dépôt d'un code, jeton du code, quotas, refus unique ; `enrolment_door = false` le ferme |
| origine publique d'Astra | tout Internet, si l'opérateur l'expose | preuve de clé PQ, pas d'ouverture de campagne |
| API de la gateway | pairs admis | adresse de tunnel, drapeau `admin` |
| console web | navigateur d'un administrateur | contrôle d'origine, JSON obligatoire |
| socket d'administration | comptes locaux de la gateway | identité donnée par le noyau |
| canal moteur / interface | programmes locaux du poste | droits du canal, contrôle du processus client |
| fichiers importés | tout canal d'échange | signature, analyse stricte, bornes de taille |
| artefacts livrés | canal de livraison | double signature, séquence |
| disque éteint | présence physique | TPM, DPAPI, coffres |

## 5. Scénarios

« Résiduel » dit ce que l'attaquant garde même si tout fonctionne. Le préfixe
`SRS-` est omis dans la colonne des contre-mesures.

| ID | Scénario | Adversaire | Contre-mesures | Résiduel |
| --- | --- | --- | --- | --- |
| SEC-SCN-01 | enregistrer le trafic et le déchiffrer plus tard | SEC-ADV-01 | NEG-001, NEG-009, PSK-013 | en `static_psk`, un secret volé ouvre toutes les sessions ; un profil WireGuard ordinaire n'est pas protégé |
| SEC-SCN-02 | se faire passer pour la gateway | SEC-ADV-02 | NEG-003, NEG-005, ADM-010 | dépend de la comparaison d'empreinte faite par l'utilisateur (SYRS-ENV-08) |
| SEC-SCN-03 | rejouer ou détourner une requête signée | SEC-ADV-02 | NEG-004, NEG-005, NEG-011 | aucun connu |
| SEC-SCN-04 | faire baisser le niveau de protection | SEC-ADV-02, SEC-ADV-04 | NEG-007, NEG-008, PSK-007, PSK-008 | une modification locale du fichier de configuration |
| SEC-SCN-05 | saturer la négociation | SEC-ADV-03 | NEG-014, NEG-015, NEG-016 | saturation du lien, ou très grand nombre de sources réelles |
| SEC-SCN-06 | savoir qui est admis | SEC-ADV-02 | NEG-006, NEG-013 | les temps de réponse ne sont pas constants |
| SEC-SCN-07 | utiliser une identité de négociation volée sans la clé WireGuard | SEC-ADV-05 | PSK-002, PSK-004, PSK-011 | gêne répétée du pair visé, dans la limite des quotas |
| SEC-SCN-21 | utiliser une clé WireGuard volée sans l'identité de négociation | SEC-ADV-06 | PSK-013, PSK-068 | un pair `static_psk` sans PSK, ou un pair WireGuard ordinaire, n'a que cette clé pour le protéger |
| SEC-SCN-22 | s'interposer au guichet d'enrôlement | SEC-ADV-02 | ADM-045, ADM-050 | il peut bloquer l'ajout, pas le détourner |
| SEC-SCN-23 | rejouer une admission après un retrait | SEC-ADV-02, SEC-ADV-04 | ADM-047, ADM-048 | le registre des `request_id` doit survivre au redémarrage |
| SEC-SCN-24 | inonder ou sonder le guichet | SEC-ADV-02 | ADM-051, ADM-052 | des sources distribuées peuvent épuiser le budget global et retarder un ajout |
| SEC-SCN-25 | lire le code sur l'écran et s'enrôler à la place de l'appareil | SEC-ADV-02 | ORI-031, ORI-032 | si l'appareil attendu ne dépose rien, l'intrus peut être autorisé sous le nom attendu (SEC-RIS-13) |
| SEC-SCN-26 | substituer son autorité au nouvel appareil, ou occuper les places d'un code | SEC-ADV-02 | ORI-030, ADM-054, ADM-055 | qui lit le jeton sur le transport peut bloquer l'ajout, pas forger |
| SEC-SCN-08 | viser un autre pair depuis un tunnel valide | SEC-ADV-04 | NEG-006, PSK-019, PSK-020, API-002, API-005 | trafic entre clients selon la politique déclarée |
| SEC-SCN-09 | faire passer du trafic pendant une panne | SEC-ADV-02 | TUN-001, TUN-006, TUN-007, FW-001, FW-002 | si le processus d'Orion meurt, le poste repart en clair (SDD-LIM-01) |
| SEC-SCN-10 | continuer après un retrait | SEC-ADV-04 | ADM-006, ADM-013, PSK-010 | une édition à la main, sans verrou, peut encore réécrire le poste |
| SEC-SCN-20 | continuer après une révocation sans retrait | SEC-ADV-04 | PKI-017, PKI-043, ADM-034 | le tunnel monté tient jusqu'à PAR-08 en `ml_kem`, sans limite en `static_psk` (SEC-RIS-08) |
| SEC-SCN-11 | lire les secrets d'une gateway éteinte | SEC-ADV-06 | TPM-001, SEC-001, SEC-010 | clés de service et de canal d'Astra en clair sur disque : SEC-013 |
| SEC-SCN-12 | remettre un ancien état | SEC-ADV-06 | TPM-004, PKI-008, PKI-063, UPD-004 | restauration complète d'un poste (SDD-LIM-04) ; ancienne copie du registre de certificats remise en place (ROTATION §10.2) |
| SEC-SCN-13 | profiter d'une mise à jour système | SEC-ADV-06 | TPM-006, TPM-007 | lecture pendant la fenêtre ouverte (SDD-LIM-05) |
| SEC-SCN-14 | lire les secrets d'Orion depuis un programme local | SEC-ADV-07 | ORI-005, ORI-006, ORI-007 | sous Linux, aucun profil protégé n'est enregistré (SDD-LIM-02) |
| SEC-SCN-15 | livrer un binaire piégé | SEC-ADV-08 | UPD-001 à UPD-006 | première installation sans racine locale (SDD-LIM-10) |
| SEC-SCN-16 | envoyer un faux profil ou une fausse invitation | SEC-ADV-08 | ADM-008, ADM-011, ADM-012, ORI-010 | même dépendance à la comparaison d'empreinte |
| SEC-SCN-17 | piloter le navigateur d'un administrateur | SEC-ADV-09 | API-006, API-007 | extension de navigateur malveillante |
| SEC-SCN-18 | prendre le contrôle d'Astra | SEC-ADV-10 | PKI-003, PKI-004, PKI-019, OPS-005 | renouveler des pairs déjà admis jusqu'à la fin de la délégation |
| SEC-SCN-19 | voler une clé matérielle | présence physique | PKI-002, PKI-018 | une seule clé suffit à ouvrir le coffre si son code est connu |

## 6. Risques résiduels à accepter

Ces points demandent une décision du responsable. Deux acceptations sont consignées
à ce jour : SEC-RIS-01 et SEC-RIS-10.

| ID | Risque | Exigence touchée | Origine | Décision attendue |
| --- | --- | --- | --- | --- |
| SEC-RIS-01 | trafic du poste en clair si le moteur ou l'interface d'Orion meurt | SYS-12 | ADR-001 §3 bis, SDD-LIM-01 | **accepté le 24 décembre 2026** : un Orion en panne ne coupe pas le poste |
| SEC-RIS-02 | copies du volume d'Astra antérieures au chiffrement de l'émetteur délégué | SRS-SEC-012 | ECARTS §4, ECA-09 | tirer une nouvelle délégation après la mise à jour |
| SEC-RIS-03 | un seul opérateur : deux clés matérielles ne prouvent pas deux personnes | SRS-PKI-018 | SDD-LIM-07 | accepter, ou prévoir un quorum |
| SEC-RIS-04 | Astra et la gateway partagent la même machine | SYS-19 | SDD-LIM-06 | accepter, ou séparer |
| SEC-RIS-05 | première installation fondée sur une vérification humaine | SYS-25 | SDD-LIM-10 | accepter |
| SEC-RIS-06 | certificat PQ trop long accepté à la vérification | SRS-PKI-048 | ECA-04 | **réglé le 26 décembre 2026** : la vérification le refuse |
| SEC-RIS-07 | aucun audit de sécurité externe n'est consigné dans le dépôt | toutes | constat du 23 décembre 2026 | en commander un, ou accepter |
| SEC-RIS-08 | révoquer sans retirer laisse le tunnel monté, sans limite de durée en `static_psk` | SYS-31 | V5 et ROTATION §10.2 | accepter avec consigne, ou lier les deux gestes sur la gateway |
| SEC-RIS-09 | une configuration préparée avant un retrait et reposée après, à la main ou par `helios network load`, réadmet le poste | SYS-15 | V5 §11.2 | accepter avec consigne : relire la liste des pairs avant de reposer un fichier |
| SEC-RIS-10 | trafic du poste en clair après l'échec affiché d'une connexion, qu'un attaquant réseau peut provoquer en bloquant le port | SYS-12 | ADR-001 §3 bis | **accepté le 24 décembre 2026**. Sous Windows, le trafic repart environ deux secondes avant l'affichage, le temps du retrait : **accepté le 26 décembre 2026** |
| SEC-RIS-11 | le temps de réponse à un refus n'est pas constant et peut aider à deviner sa cause | SRS-NEG-025 | V5 §17.3 | accepter : le sondeur est déjà admis, et les quotas bornent ses essais |
| SEC-RIS-12 | une ancienne copie du coffre, ouverte par une clé retirée depuis, admet un appareil depuis Internet | SRS-ADM-045 | ADR-010 | **accepté avec l'ADR-010** : copies du coffre traitées comme sensibles ; seule la rotation de `CA-PQ` les révoque |
| SEC-RIS-13 | le code vaut le droit de demander : volé, il laisse un intrus proposer un appareil sous le nom attendu | SRS-ORI-032 | ADR-011 | **accepté avec l'ADR-011** : second toucher sous le nom ; si l'appareil attendu ne reçoit rien, retirer le pair |

## 7. Vérifications de sécurité

| Contrôle | Où |
| --- | --- |
| tests d'invariants, essais adverses, séquences aléatoires | [VTP §3](VTP.md#3-campagnes) |
| fuzzing des analyseurs exposés | [VTP §3](VTP.md#3-campagnes) |
| vulnérabilités et licences des dépendances | [SBOM §5](SBOM.md#5-contrôles) |
| preuve formelle | campagne séparée, sans résultat à ce jour ; correspondance dans [FORMAL-MAPPING](FORMAL-MAPPING.md) |

Le signalement d'une vulnérabilité suit [SECURITY.md](../../SECURITY.md).
