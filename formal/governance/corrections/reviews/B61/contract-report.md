# B61 (FIX-02) : rapport du producteur de contrat

Branche `fix/formal-lot5`, base `befa0f27`, tête `ed815262` (22 commits, un par fiche : `befa0f27..ed815262`).
Fichiers touchés : `docs/specification/NEGOCIATION-DE-CLE-V5.md` (V5) et `docs/specification/ROTATION-CERTIFICATS.md` (ROT, D-43 seulement).
Les numéros de ligne sont ceux du fichier à la tête ; la fiche citait ceux de `bdb4778e`.

## Fiches

| Fiche | Commit | Sections | Avant / après |
| --- | --- | --- | --- |
| D-05 | d970c571 | §11.1 intro, §11.2 étape 6 | « sans changer la génération » devient « en incrémentant la génération » ; §11.1 nomme les deux mutations (réservation, commit). |
| D-19 | 14366832 | §11.1 tableau et paragraphe, §11.3 | `preparing` dès la réservation, avant toute écriture backend ; la restauration réécrit le PSK précédent que la pose ait commencé ou non. Pas de « idempotent ». |
| D-16 | 9cdf766b | §11.1 tableau, priorité 3 | Colonne « délai, événement différé » retirée ; priorité 3 : jamais d'échéance sur un candidat, après commit mesure depuis la pose, après rollback évaluation immédiate (24 h, volume, récupération) sans sondage. 10 s non écrit. Étiquette §12.3 prise en compte (pas de changement de clause). |
| D-17 | 5eb23560 | préambule (amendement 2026-10-19), §11.1 | Priorité 1 : retrait du plan de données, puis révocation du slot (génération, `revoked`, cache PSK) à la publication de la configuration, donc avant toute réadmission. Invariant de non-réutilisation de la baseline rendu vérifiable. |
| D-18 | 8cb7b018 | §11.1, §13 étape 4 | « même sérialiseur par clé » devient « sérialiseur couvrant au moins la clé du pair » ; la contrainte « pair authentifié par TLS, jamais valeur avant authentification » est gardée ; exclusion plus large admise. |
| D-20 | 2c55c227 | §11.1 tableau et paragraphe, §12.2 (deux endroits) | Tout slot naît `empty` ; `configured_static` au commit statique ; `empty` n'implique pas absence de PSK ; fermeture pendant `preparing` restaure l'état précédent et réécrit le PSK statique. |
| D-24 | f54e1f0a | §11.2, §11.3 | « si, et seulement si » + liste fermée devient règle générale (tout échec avant la signature, jamais après), liste indicative étendue ; rollback conditionnel, slot déplacé = no-op, non restauré. |
| D-26 | 26d4a78b | §11.3 | Limite connue : restauration en échec, état du PSK incertain, slot `preparing`, échec fermé, pas de reprise automatique, sorties retrait+réadmission ou redémarrage. Pas de « aucun PSK incertain ». |
| D-30 | e0447cfd | §4.5 (tableau et paragraphe), §11.3 | Repos armé dès l'installation tentée (abouti, échoué ou annulé). |
| D-12 | 2d65138f | §3.3, §3.4, §11.2 étape 2 et paragraphe, §11.3 | Confiance du client relue au commit (validité, révocation, épingles et ancres) ; échec = refus + rollback conditionnel. Décision du responsable du 2026-12-18. |
| D-10 | 6f1abed3 | §6.1 règles 5 et 7, §13 étape 4 | Challenge consommé à la lecture de la première requête, avant tout contrôle ; liste de l'étape 4 réordonnée (challenge d'abord, point 12 = réservation de génération seule) ; consommation non attribuée au sérialiseur du pair. |
| D-56 | 9b3593e0 | §11.2 (nouveau paragraphe « Règle de l'état initial »), §13 étape 8 | « aucun handshake » distinct de « inconnue ». Gateway : référence lue en direct après l'acquittement de la pose, « aucun » = aucun handshake enregistré. Orion : lue une fois le pair fixé, inconnue = échec de la preuve. |
| D-01 | 2731f505 | §11.2 étape 3 et paragraphe de preuve, §13 étapes 6 et 8, §22 | Séquence du watcher supprimée partout ; valeur brute strictement postérieure à la référence ; rédaction séparée gateway / Orion ; étape 6 alignée (référence après la pose, sous le verrou, avant de répondre) ; ligne de crate §22 corrigée. |
| D-31 | 68a8aa6a | §11.4 | « deux secondes » devient « onze secondes », avec la raison (repos de 10 s) et renvois §4.5, §11.3, §12.5. |
| D-40 | 26b80d6d | §12.2, liste d'essais §17 (déconnexion Orion) | Ordre : `release`, zéroïsation de sa copie, démontage. §7.5 déjà conforme. |
| D-51 | 6ddfbfd6 | §7.5, §12.2 | Pas de détection préalable d'un tunnel mort (aucun seuil) ; `release` tenté dans le tunnel, borné à 2 s, sans repli public ; adresse absente ou hors `AllowedIPs` refusée avant signature. |
| D-32-contrat | add0dbfa | §13 diagramme et étape 9 | Vérifier le commit, fermer, puis `Up` ; `Up` conditionné au commit vérifié. |
| D-39-contrat | d730fa0d | §12.3 (nouveau paragraphe) | Confirmation en échec après la preuve : restauration désarmée à la preuve ; deux issues (gateway commitée : §11.5, PSK identiques ; gateway restaurée : divergence jusqu'au vieillissement du handshake puis §12.5). |
| D-43 | 99ec6ce0 | ROT (paragraphe de récupération cliente, avant « Avant `activation_at` »), V5 §12.3 puce `activation_at` | Promotion échue appliquée avant toute négociation, pré-WireGuard ou dans le tunnel. |
| D-42-contrat | 9de3f1b7 | §13 étape 7 | Sans paire acceptée (premier essai, redémarrage) : paire suivante d'abord, puis l'autre sur `rejected` ; ordre d'essai seulement, rien n'est élargi ; six négociations au plus sous la limite de huit du §4.5. |
| D-42-contrat-ancres | 42d0087a | §3.4, §13 étape 7 | « CA-PQ épinglée » devient « ancre en vigueur à l'instant » avec provenance (épinglée, ou suivante authentifiée par la transition signée, ROT §9.2, deux au plus). |
| D-55-contrat | ed815262 | §3.3 | « jamais » vaut pour tout profil qui a un état de confiance ; exception écrite : profil sans bloc de confiance (antérieur au §19) vérifié contre l'épingle d'enrôlement, ne pivote pas ; un état présent mais révoqué ou illisible reste refusé. Seul relâchement du lot, approuvé. |

## Occurrences hors fiche corrigées

- D-17 : l'amendement du 2026-10-19 du préambule (« le slot l'apprend... ») est complété pour dire que la section et le balayage complètent la révocation faite à la publication de la configuration.
- D-30 : la ligne du tableau §4.5 et le paragraphe §4.5 (clauses de la fiche) ; pas d'autre occurrence trouvée (l. 35 et 57 du préambule cohérentes).
- D-20 : §12.2, deux formulations (`revient`, `rollbacke vers configured_static`).
- D-40 : la ligne de la liste d'essais de §17 (déconnexion Orion) ; §16 inchangé.
- D-01 : tableau §22 (ligne `helios-wireguard`), diagramme §13 inchangé (générique).
- D-43 : puce `activation_at` de V5 §12.3.

## Contrôles

- `grep watcher` : aucune occurrence.
- Validateurs `check_*.py` et `validate_registry.py` : `errors: 0` partout (check_corrections : 60 fiches, errors=0), sauf `formal/results/ind-01/check_ind01.py` : `errors: 2` (suivi régénérable `tracking.yaml`, `SUIVI.md`). Cause sans lien avec mon périmètre : le script ne lit ni V5 ni ROT (il lit `VERIFICATION-FORMELLE-NEGOCIATION-V5.md` et des YAML de formal). Je n'ai pas pu rejouer la base à froid (le script cherche la racine du dépôt), donc « préexistant » est déduit, non mesuré.
- Ancres : toutes les ancres internes de V5 résolvent, sauf `#113-rollback` dans le préambule (l. ~58), préexistante et hors fiche (devrait être `#113-causes-de-rollback`), non corrigée.
- `__pycache__` supprimés ; aucun TODO ; aucun chemin personnel ; `docs/adr/` intact.

## Non tranché ou à signaler

- ADR-005 l. 377-378 « deux secondes » (D-31) et l. 816-819 « à l'acceptation » (D-10) : signalés, non édités.
- D-10 : l'ordre de l'étape 4 change (challenge en premier). Le texte « Tout échec produit un unique `rejected` » est conservé tel quel ; la réalité du code (`protocol` pour un défaut de forme) n'est pas décrite. Le code d'erreur d'une requête cumulant deux défauts peut donc changer, comme la fiche le dit.
- D-56 : le contrat dit qu'Orion lit sa référence « une fois le pair fixé, avant d'attendre le handshake de preuve » sans la situer par rapport à la pose du PSK côté Orion ; c'est la formule de la fiche. Le code doit en tenir compte au renouvellement (le pair est réinscrit).
- D-12 : le contrat dit « relire » la confiance sans préciser l'ordre exact entre cette relecture et l'étape 3 (handshake) ; elle est placée à l'étape 2, comme les autres vérifications, avant toute pose de plancher.
- D-17 : j'ai écrit que la révocation du slot a lieu « à la publication de la configuration » (c'est la correction de code décrite par la fiche) ; si le code retient une autre forme (échec de la réadmission d'un slot non révoqué), le texte devra suivre.
- D-16 : le contrat dit « après rollback, évaluation immédiate » ; la contrainte de test (cas `Committed` échu) relève du code.

## Ronde de correction 1

Plage : `ed815262..e7ba85a8` (8 commits). Revue : `contract-review.md`.

| Constat | Ce qui a changé | Commit |
| --- | --- | --- |
| I-1 (D-12) | La relecture de la confiance du client quitte l'étape 2 du §11.2 et ouvre l'étape 4, après l'attente de la preuve et avant le plancher. L'étape 2 garde signature, challenge, transaction. §3.4 et le paragraphe du §11.2 renvoient à l'étape 4 ; §3.3 renvoie au §11.2 sans numéro. Aucun autre renvoi. | 71dccb0d |
| I-2 (D-56) | Orion lit sa référence une fois le pair fixé avec le PSK candidat posé ; un pair déjà fixé avec l'ancien PSK (renouvellement) laisse la référence inconnue ; inconnue = preuve en échec. §13 étape 8 aligné. | 208e772b |
| M-1 (D-26) | « ni récupération » retiré. | 285554a6 |
| M-3 (D-30) | Préambule aligné (deux endroits) ; l'ancre cassée `#113-rollback` de cette ligne corrigée en `#113-causes-de-rollback`. | 667b021d |
| M-2 (D-10) | Règle d'ordre du §5 : consommer le challenge à la lecture de la première requête, puis authentifier. | ad81de57 |
| M-5 (D-17) | Priorité 1 : le rollback antérieur ne recrée pas le pair car la génération est incrémentée et la garde de la priorité 5 le rend no-op. | 5547b146 |
| M-4 (style) | Paragraphes trop longs re-justifiés à 80 colonnes (V5 et ROT), sans changement de mots ; un seul commit nommant les fiches concernées. Restent longs : lignes de tableau et lignes de lien. | e7ba85a8 |
| M-6 (D-10) | Laissé tel quel : « unique `rejected` » couvre déjà un challenge absent ou consommé (§5.3). | aucun |

Contrôles refaits : `grep watcher` vide ; validateurs `errors: 0` sauf `check_ind01.py` (`errors: 2`, inchangé, indépendant des deux fichiers) ; ancres V5 : plus aucune cassée ; `__pycache__` supprimés.
