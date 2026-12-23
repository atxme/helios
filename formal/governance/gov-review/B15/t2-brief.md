# B15 tâche 2 : PROP-IDE (identité, format, authentification)

Lis d'abord `~/.cache/helios-formal/b15/common.md` : il s'applique en entier.

- Registre : `PROP-IDE`, « Décomposer identité, format et authentification », livrable « Propriétés élémentaires et traces nominales ».
- Obligations : `IDE-01` (Authentification, Audit), `IDE-02` (Authentification, État), `IDE-03` (Authentification, État), `IDE-04` (Authentification, Fonctions), `FIL-01` (Fonctions, Audit), `FIL-02` (Fonctions), `FIL-03` (Fonctions, État), `AUT-01` (Accord injectif, Fonctions), `AUT-02` (Authentification, Accord), `AUT-03` (État, Cible).
- Périmètre d'écriture : `formal/properties/prop-ide/` uniquement. `formal/properties/prop-fra/` (tâche 1) est une entrée : même forme de registre, même validateur `check_props.py`. S'il te manque une règle, demande-la dans ton rapport ou ajoute un contrôle propre au lot dans `prop-ide/` ; ne modifie pas `prop-fra/`.
- Consommateurs directs : `TAM-02`, `TAM-03`, `TAM-04`, `TAM-05`, `TLA-04`, `TLA-08`, `TIM-02`, `RUST-01`, `RUST-05`, `RUST-10`, `EXP-07`.

## Points imposés
1. `AUT-01` : l'accord injectif nomme **chaque paramètre** engagé (transaction, challenge, mode, matériel de clé, deux identités WireGuard, gateway attendue, certificats visés ; pour la réponse : ciphertext, mode, identités, délais signés), avec le sens de l'accord (qui conclut quoi sur qui) et la condition de compromission. La liaison à la gateway visée, que `FRA-02` ne prouve pas, est ici.
2. Compromission : reprends les lignes 88-103 du catalogue. Pour chaque énoncé d'authentification, dis sous quelles divulgations (clé TLS seule, ML-DSA seule, WireGuard seule, mélanges de générations) il reste revendiqué, avec les profils de `adversary.yaml`. Réserve B12 N-3 : le noyau de 19 profils ne porte pas la revendication d'`IDE-04` : traite-la (énoncé, profil proposé, ou manque nommé).
3. `IDE-02` : unicité au chargement et au rechargement comprise ; D-44/D-49 l'ont ajoutée au code, l'énoncé reste normatif.
4. `IDE-03` : même génération cliente admise côté gateway ; feuille exacte employée côté Orion ; chevauchement et retrait.
5. Réexamens que B15 doit rendre (`CORRECTIONS.md` §4) : **D-12** (confiance du client relue au commit : `IMP-17`, `IFC-02.c3`), **D-42** et **D-55** (paire TLS/PQ visée, racines TLS prises dans l'état de confiance, §3.3 et §13 étape 7), **D-55-contrat** (profil sans état de confiance), **D-47** (`AMB-89`, les deux attentes du commit) et **D-56** (référence de handshake établie à la pose, §11.2 : touche `AUT-03`). Pour chacun : ce qui change dans la lecture de l'entrée, et la propriété qui porte la nouvelle règle.
6. `AUT-03` et `ETAT-03` : `AUT-03` porte l'ordre côté Orion (pose, handshake attendu, confirmation, puis fin après vérification du commit) ; la preuve par le handshake elle-même relève d'`ETAT-03` (`PROP-ETAT`, B16). Dis où passe la frontière. Réserve B09 : le candidat de contenu `IMP-01`+`IMP-02`+`HYP-09` pour `H-ETAT03-*` ne doit pas être équivalent à `ETAT-03` ; dis ce que `AUT-03` en importe. Composante Cible : ouverte sans mesure.
7. `FIL-01`/`FIL-02`/`FIL-03` : énoncés sur des fonctions (décodage, encodage canonique, bornes `[1, 45]` s, durée selon le mode, champs exclusifs). Injectivité de l'encodage formulée exactement (domaine, versions, objets) ; « rejeté avant mutation du slot » est un énoncé d'état séparé.
8. `static_psk` : dis pour chaque propriété si elle s'y énonce ; NV-01 et NV-02 (réserves B11 et B12).

## Livrables
1. `prop-ide.yaml` (même forme que `prop-fra.yaml`), 2. `PROP-IDE.md` (engendré ou contrôlé contre le YAML), 3. cas invalides seulement si tu ajoutes des contrôles propres au lot, 4. mutations de ces seuls contrôles (`~/.cache/helios-formal/b15/mut-t2/`).

## Rapport
`~/.cache/helios-formal/b15/t2-report.md`, mêmes rubriques que la tâche 1, plus le résultat des réexamens du point 5. Réponse finale courte : statut, commits, une ligne de contrôles, préoccupations.
