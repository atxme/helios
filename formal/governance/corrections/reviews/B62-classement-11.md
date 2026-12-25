# B62 : relecture du classement de D-148 à D-151
Date : 2026-12-25. Relecteur de classement, distinct du coordinateur.
Fiches `a_classer`, relues en lecture seule sur `main` `89185feb` (rien compilé ni exécuté :
« confirmé » veut dire confirmé par lecture). Chemins sous `crates/`. ROT =
`docs/specification/ROTATION-CERTIFICATS.md`, V5 = `docs/specification/NEGOCIATION-DE-CLE-V5.md`.

| Fiche | Verdict sur le constat | Disposition retenue | Gravité |
| --- | --- | --- | --- |
| D-148 | confirmé | `code` (message seul) | faible |
| D-149 | reproduit et corrigé sur branche (non rejoué ici) | `code+contrat`, campagne | moyenne |
| D-150 | précisé : refus dès Astra, correction proposée insuffisante | `code+contrat` | élevée |
| D-151 | (1) confirmé, (2) sans effet établi, (3) confirmé et sans écrivain second | scinder | faible |

## D-148
- **Code.** `heliosd/src/daemon.rs:226-229` annonce un démarrage fermé et la route API ; le démon s'arrête (D-146). La commande locale est `heliosd init-identity` (après `provision-tpm`).
- Ne pas toucher à la socket : retarder son lancement ou refuser dans `network_set` change un comportement pour un effet nul (V5 §11.2 dit qu'une gateway sans identité prend celle du corps).
- Conditions : le message dit que le démarrage s'arrête, nomme la commande, ne contient aucune clé ; comportement d'arrêt et kill-switch inchangés. Aucun essai nouveau exigé (texte de journal) ; la suite existante passe.

## D-149
- **Gravité moyenne** : le PSK en service n'est plus retiré (SRS-PSK-013 et 052) et le pair ne renégocie plus jusqu'au redémarrage ; il faut un plan de données qui refuse deux écritures, aucun cas observé.
- **Phrase de §11.3.** C'est une « Limite connue », pas un invariant : D-26 l'a consignée en refusant d'en faire une norme. La reprise ne desserre rien (slot fermé jusqu'à l'acceptation, SRS-PSK-031 liste déjà « une restauration réussie »), aucun format. **Campagne**, pas responsable. La question 24 (a à d) porte sur le plafond de D-112, non sur cette phrase.
- Conditions (déjà relues ailleurs, à vérifier à la fusion) : reprise sous le même sérialiseur, génération et admission relues ; jamais après un commit ou un retrait.
- `49f2cb70` et `5ed58dd4` précèdent les commits du plafond : ils sont fusionnables seuls si D-112 attend les réponses à la question 24.

## D-150
- **Gateway.** Après redémarrage dans [`activation_at`, `retire_active_at`), la feuille candidate est servie (`heliosd/src/key_negotiation/identity.rs:312-366`) et signe (352-360). Mais le reçu **nomme** la feuille active (`helios-provisioning/src/certificates/staging.rs:229`) : signataire et empreinte divergent.
- **Astra refuse le premier.** Il vérifie sous la feuille servie (`astra/src/renewal/stage.rs:126`, `aether/src/certificates/client/stage.rs:524`) : empreinte différente, aucun grant. Puis deux autres vérificateurs n'acceptent que l'active : le commit gateway (`staging.rs:297-320`) et Orion (`orion-core/src/certificate_renewal/exchange.rs:491-500`, récupération `certificate_recovery.rs:454-458`). Accepter la suivante dans Orion seul ne corrige rien.
- **Contrat.** ROT §7.3 : signé par « la leaf gateway active » ; §6.3 et §3.2 : en chevauchement la gateway sert la nouvelle, Orion accepte les deux ; « active » y nomme « la leaf actuellement servie ». `acceptable_pq_fingerprints` (`gateway_identity.rs:122`) ajoute bien la suivante dès `activation_at` pour la négociation.
- **Utilisateur.** Seulement pour une rotation de la feuille PQ, gateway redémarrée. Aucun renouvellement client jusqu'à `retire_active_at` (30 jours au plus). Il ouvre à 80 % de 90 jours, soit 18 jours de marge (moins pour une feuille plus courte) : le certificat peut expirer, et la récupération passe par les mêmes reçus. Perte d'accès, en échec fermé : élevée.
- **Correction la plus sûre.** Le reçu nomme la feuille qui le signe (la servie) ; le commit gateway et Orion (renouvellement et récupération) acceptent le couple clé et empreinte de l'active, ou de la suivante si `next_is_acceptable(now)`, issue de la transition signée installée. Astra inchangé, aucun format changé. Ancien Orion : refus comme aujourd'hui.
- Écartée : signer avec l'ancienne clé pendant le chevauchement garde §7.3 mais oblige à étendre la vue servie à Astra (canal privé, format).
- Conditions : clé et empreinte jamais mêlées ; suivante refusée avant `activation_at` et après révocation ; après `retire_active_at`, seule la nouvelle ; ROT §7.3 et §3.2 précisés.
- Responsable : non (ROT accepte déjà les deux identités en chevauchement, aucune confiance nouvelle). Il le deviendrait si l'on changeait le format du reçu ou du canal.
- **Essais** : d'abord rouge, chaîne complète gateway, Astra, commit, Orion avec rotation PQ, après redémarrage dans la fenêtre ; puis sans redémarrage, rollback de service, rotation TLS seule, à `activation_at` moins une seconde, suivante non installée chez Orion, reçu signé par une clé et nommant l'autre.

## D-151
- **(1) `code`, faible** (garder D-151). `orion-engine/src/service/certificates.rs:380-400` : seul `Committed` retire la session ; `OperationFailed` ou une opération disparue la font reprendre jusqu'au redémarrage (aggrave D-150). Retirer seulement sur échec terminal (`OperationFailed`, demande expirée, 24 h) ; jamais sur transport, autorité indisponible ou `503` ; les clés candidates d'un commit peut-être arrivé ne sont pas jetées avant l'expiration du bail. Essais : chaque cas, et une nouvelle ouverture ensuite.
- **(2) nouvelle fiche, `code`, faible.** « Dû » est lu sur la copie (`promotion.rs:66`) et l'enregistrement d'identité est lu puis écrit sans verrou. Deux premières promotions écrivent la même chose (`identity_store.rs:284-292`, idempotent) ; il faudrait un renouvellement entier entre lecture et chargement pour installer un autre candidat. Correction : un verrou de processus sur les écritures d'identité, « dû » relu sous lui ; essai à deux promoteurs, et avec `select_previous`.
- **(3) `clos`, limite écrite.** Seule `apps/orion` pilote `orion-engine`, sous le greffon d'instance unique (`apps/orion/src-tauri/src/main.rs:882`) ; `tools/helios` n'emploie de `orion-core` que les profils. L'instance unique vaut par session utilisateur, comme le magasin. À écrire là où `WRITES` est déclaré (`certificates.rs:105`) ; à rouvrir si un second écrivain apparaît.

## Questions au responsable
Aucune nouvelle.

## Ordre de correction recommandé
D-150, D-149 (fusion), D-151 (1), D-148, D-151 (2).

## Non vérifié
Rien exécuté. Le chemin de récupération côté Astra (seul son vérificateur Orion est relu) ; le reçu gardé par Astra après un refus (reprise possible avec le même reçu) ; le contenu de la correction de D-149 ; deux sessions Windows du même compte.
