# CONOPS — Concept d'exploitation

Statut : non normatif, voir [README §1](README.md#1-statut). Ce document dit à
quoi sert le système, pour qui, et comment il est utilisé. Il ne contient pas
d'exigence : elles sont dans le [SyRS](SyRS.md).

## 1. Besoin

Des postes distants doivent joindre un réseau privé, et au besoin sortir sur
Internet, à travers une machine que l'exploitant possède. L'exploitant veut :

- que le trafic enregistré aujourd'hui reste illisible, même le jour où un
  ordinateur quantique existera ;
- qu'une panne coupe l'accès au lieu de laisser passer du trafic en clair ;
- décider seul qui entre, sans service tiers ;
- couper un poste retiré sans attendre ni redémarrer ;
- que l'entretien courant ne demande aucun geste.

## 2. Système

| Constituant | Rôle | Emplacement |
| --- | --- | --- |
| **Helios** | gateway : tunnel, pare-feu, négociation, admission, API et console | machine Linux avec TPM |
| **Orion** | client de l'utilisateur ; poste de travail de l'opérateur | Windows ; Linux avec limites |
| **Astra** | coordination des certificats | conteneur sur la gateway |
| **Outils** | administration, installation, signature des livraisons | gateway et poste de l'éditeur |

L'architecture est dans le [SAD](SAD.md).

## 3. Acteurs

| Acteur | Fait | Ne peut pas |
| --- | --- | --- |
| Utilisateur | se connecte avec son profil | agir sur la gateway |
| Pair administrateur | lit et modifie la gateway, dans le tunnel | utiliser les clés d'autorité |
| Administrateur local | intervient sur la machine de la gateway (root ou groupe `sudo`) | utiliser les clés d'autorité |
| Opérateur | invite, approuve, révoque, fait tourner les autorités, avec ses clés FIDO2 | signer une livraison |
| Éditeur | signe les artefacts livrés | accéder aux gateways |

Une même personne peut tenir plusieurs rôles ; les secrets de chaque rôle
restent séparés.

## 4. Cas d'utilisation

| ID | Cas | Acteur | Déroulement | Résultat | Conception |
| --- | --- | --- | --- | --- | --- |
| UC-01 | Installer une gateway | administrateur local, éditeur | vérifier l'empreinte du lot hors bande, lancer l'installateur, régler le réseau | gateway fermée, prête à admettre | SDD-SEQ-01 |
| UC-02 | Créer le domaine de confiance | opérateur | enregistrer deux clés FIDO2, créer les autorités, amorcer la gateway | autorités hors de la gateway | SDD-SEQ-08 |
| UC-03 | Enrôler un poste | opérateur, utilisateur | invitation, confirmation de l'empreinte par un autre canal, demande, admission, document de profil | poste admis, clés privées restées sur le poste | SDD-SEQ-06 |
| UC-11 | Ajouter son propre poste | opérateur avec son coffre | nom, adresse de la gateway, un toucher de clé | poste admis sans droit d'administration, profil importé, depuis un réseau quelconque | SDD-SEQ-12 |
| UC-04 | Se connecter | utilisateur | choisir un profil, connecter | tunnel monté avec un PSK neuf | SDD-SEQ-03 |
| UC-05 | Rester connecté | aucun | renouvellement du PSK dans le tunnel, reprise après coupure | pas de geste ; courte interruption possible | SDD-SEQ-04 |
| UC-06 | Se déconnecter | utilisateur | déconnecter | PSK libéré, adaptateur retiré | SDD-SEQ-05 |
| UC-07 | Renouveler un certificat | aucun | Orion demande, Astra émet, la gateway valide | génération suivante active | SDD-SEQ-07 |
| UC-08 | Récupérer un poste expiré | utilisateur, opérateur | preuve de l'ancienne clé, accord d'une clé matérielle | poste de nouveau admis, sans réenrôlement | SDD-SEQ-07 |
| UC-09 | Retirer un poste | pair administrateur, opérateur | retirer son admission | tunnel coupé sans redémarrage ; le poste ne revient que par une nouvelle admission | SDD-SEQ-05 |
| UC-10 | Changer une autorité | opérateur | campagne, deux clés matérielles, double signature | recouvrement, puis nouvelle autorité seule | SDD-SEQ-08 |
| UC-11 | Mettre à jour la gateway | pair administrateur | téléverser, confirmer la séquence | nouvelle version, ou retour automatique à la précédente | SDD-SEQ-09 |
| UC-12 | Mettre à jour le système de la gateway | administrateur local | armer la fenêtre TPM, mettre à jour, redémarrer | secrets conservés | SDD-ETA-05 |
| UC-13 | Récupérer une gateway dont la mesure a changé | administrateur local, éditeur | autorisation signée, séquestre WireGuard | identité restaurée | SDD-ETA-05 |
| UC-14 | Voyager avec un poste exposé | utilisateur | profil `nomade`, passphrase | profil verrouillé dès que la session l'est | SDD-SEQ-11 |
| UC-15 | Révoquer l'identité d'un poste | opérateur | Orion retire d'abord l'admission (UC-09), puis fait signer la révocation avec une clé matérielle | identité refusée à toute nouvelle négociation, même si l'admission est rétablie par erreur | SDD-SEQ-08 |

**Retirer et révoquer sont deux gestes différents.** Retirer coupe le trafic.
Révoquer interdit l'identité pour l'avenir, mais ne coupe **pas** un tunnel déjà
monté. En cas de vol ou de perte, il faut les deux, dans cet ordre.

### 4.1 Échecs attendus

| Cas | Ce qui peut échouer | Ce que l'acteur constate | Ce qui reste garanti |
| --- | --- | --- | --- |
| UC-01 | lot modifié, matériel sans TPM | refus avant toute installation | configuration existante intacte |
| UC-03 | invitation expirée ou déjà utilisée, empreinte différente | refus motivé | aucune admission partielle |
| UC-04, connexion demandée | horloge décalée de plus de PAR-17, port public bloqué, poste retiré | échec affiché après PAR-20 essais | le poste retrouve son accès normal ; pendant les essais, aucun trafic en clair |
| UC-04, tunnel déjà monté | les mêmes causes, pendant une reprise automatique | échec affiché après PAR-20 essais | l'adaptateur reste monté : pas de trafic en clair |
| UC-05 | renouvellement manqué | rien, nouvel essai plus tard ; à la limite, reconnexion | l'ancien PSK sert jusqu'à sa limite |
| UC-07 | Astra arrêtée | rien jusqu'à l'échéance du certificat | tunnel monté conservé |
| UC-08 | ancienne clé perdue | refus ; il faut réenrôler | aucune récupération sans preuve |
| UC-09 | fichier de configuration verrouillé | retrait fait, avec avertissement | trafic coupé |
| UC-10, UC-15 | clé matérielle absente, Astra injoignable | geste interrompu, à reprendre | pour UC-15, le tunnel est déjà coupé |
| UC-11 | nouvelle version qui ne démarre pas | retour à la version précédente | réseau bloqué pendant la bascule |
| UC-12 | mesure différente de celle attendue | la gateway ne démarre pas | réseau bloqué ; récupération par UC-13 |

## 5. Modes d'exploitation

| Mode | Quand | Trafic des clients | Administration |
| --- | --- | --- | --- |
| nominal | au moins un handshake récent | relayé selon la politique | tunnel, SSH déclaré |
| attente | démarrage, ou aucun pair actif | bloqué | SSH déclaré ; tunnel dès qu'il monte |
| échec | erreur du plan de données | bloqué | SSH déclaré |
| portail captif | réseau d'accès qui exige une page web | bloqué ; le LAN n'a que le HTTP et le HTTPS | SSH déclaré |
| sans IPv6 | IPv6 configurée mais impossible à installer | relayé en IPv4 | inchangée |
| maintenance sans pare-feu | choix explicite de l'exploitant | **non filtré** | inchangée ; état signalé |
| développement (`--dev`) | poste de développement | simulé | boucle locale |

Les garanties de chaque mode sont au [SyRS §3](SyRS.md#3-modes-et-garanties), pour la gateway et pour le poste.
Astra arrêtée, les tunnels montés continuent ; les renouvellements de
certificats attendent.

## 6. Environnement

- La gateway est derrière une box ou un pare-feu qui lui redirige deux ports UDP
  (PAR-01, PAR-02).
- Une seule gateway par domaine ; pas de haute disponibilité.
- Le nombre de postes visé reste à fixer (PERF-05, PERF-06) ; aucune mesure
  n'établit de limite haute.
- Les horloges du poste et de la gateway sont synchronisées (SYRS-ENV-07).
- L'exploitant garde un accès de secours à la gateway : console ou SSH hors
  tunnel.

## 7. Hors périmètre

macOS ; sortie Internet IPv6 des clients ; résolveur DNS sur la gateway, DoH,
DoT et split DNS ; anonymisation et protection contre l'analyse de trafic ;
haute disponibilité ; quorum de plusieurs opérateurs ; validation FIPS.
