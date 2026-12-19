# B61 (FIX-02) : revue du diff de contrat

Relecteur Sonnet distinct, lecture seule. Plage `befa0f27..ed815262` (22 commits). Fichiers : `docs/specification/NEGOCIATION-DE-CLE-V5.md` (V5) et `ROTATION-CERTIFICATS.md` (ROT). `docs/adr` intact. Lignes citées : V5 à la tête `ed815262`.

## Verdicts

- Conformité (fiches, règle dure, périmètre) : ✅ (réserve sur D-12, voir I-1).
- Qualité : approuvé avec réserves.
- Décompte : Critique 0, Important 2, Mineur 6.

## Vérifications générales

- Aucun affaiblissement hors D-55-contrat, qui est écrit tel que décidé (« jamais » pour tout profil avec état de confiance, exception pour le profil sans bloc, état présent mais révoqué ou illisible toujours refusé : V5 l. 477-485).
- D-08 : aucun changement de contrat, conforme. D-12, D-16, D-17, D-56 énoncent la cible, sans mention de code à venir.
- Recherches : `watcher` absent ; `séquence` ne subsiste qu'en négation (l. 1671) et dans une phrase sans rapport (l. 1863) ; `deux secondes` ne subsiste que pour le `release` (l. 1117, 1161, 1965) et dans la mention historique volontaire du §12.5 (l. 2315) ; « CA-PQ épinglée » a disparu ; « si, et seulement si » a disparu du §11.3 ; `configured_static` et `preparing` sont cohérents entre §11.1, §11.3, §12.2 et le préambule (l. 21-51 : amendements datés, non contradictoires).
- Ancres : celles vers `#123-politique-de-renouvellement`, `#92-état-et-émission`, `#19-fin-des-chemins-hérités`, `#111-états-gateway` résolvent ; seule `#113-rollback` (préambule l. 58) est cassée, connue.
- Pas de nouvelle contradiction avec le §17 (§17.1 anti-rejeu : la consommation plus tôt ne l'affaiblit pas).

## Points signalés par le producteur

- **D-12, placement à l'étape 2 : insuffisant pour « au commit ».** L'étape 3 attend le handshake de preuve, dans le délai de confirmation (jusqu'à 45 s), puis l'étape 4 relève et persiste le plancher. Un certificat révoqué après l'étape 2 committe encore, et un plancher peut être relevé pour un client plus de confiance. La décision du responsable (« relire au commit ») est donc seulement réduite, pas supprimée. Voir I-1.
- **D-56, point de lecture côté Orion : formulation trop lâche.** « Une fois le pair fixé » ne dit pas que la lecture suit la pose du PSK candidat. Si le pair est déjà fixé avec l'ancien PSK (renouvellement), une lecture à ce moment laisse passer un handshake fait avec l'ancien PSK, ce que l'invariant d'AGENTS.md (« observed after candidate installation ») interdit. Voir I-2.
- **D-17, « à la publication de la configuration » : accepté.** C'est la cible de la fiche. Le texte (l. 1604-1613 et préambule) est cohérent. Mineur M-5 (rollback entre retrait du plan de données et révocation).
- **D-10, réordonnancement de l'étape 4 : accepté.** Conforme à la fiche (réserve « contrôle du challenge avant les contrôles de forme », point 12 sans challenge). Le changement de code d'erreur est assumé par la fiche. Mineur M-2.

## Fiche par fiche

D-05, D-19, D-18, D-20, D-24, D-30, D-31, D-40, D-51, D-32-contrat, D-39-contrat, D-43, D-42-contrat, D-42-contrat-ancres : conformes, sans ajout. D-16, D-17, D-10, D-01, D-56 : conformes sauf les points ci-dessous. D-26 : conforme avec un ajout non demandé (M-1). D-55-contrat : conforme.

## Constats

### Important

- **I-1 (D-12), V5 l. 1655-1658, 1709-1717, 553, 1757-1759 (lignes arrondies).** La relecture de confiance est à l'étape 2, avant l'attente du handshake (étape 3) et la persistance du plancher (étape 4). Correction proposée : placer la relecture immédiatement avant l'étape 4, donc après la preuve et avant tout effet durable ; garder à l'étape 2 la vérification de signature, challenge et transaction ; mettre à jour §3.3 (l. 495-497), §3.4 (l. 549-553) et le paragraphe l. 1709-1717 (« relue à l'étape 3 bis » ou renumérotation) ; l'échec reste un rollback conditionnel.
- **I-2 (D-56), V5 l. 1696-1702 et 2505-2509.** Remplacer « une fois le pair fixé » par « une fois le pair fixé avec le PSK candidat posé » (ou « après la pose du candidat et le pair fixé »), et garder « inconnue tant que ce n'est pas le cas ». Sans cela, la règle n'implique pas « handshake observé après l'installation du candidat » côté Orion.

### Mineur

- **M-1 (D-26), V5 l. 1773-1778.** « ni pose, ni commit, ni récupération » : la fiche ne mentionne que pose et commit. La récupération par vieillissement (§12.4) n'est pas établie pour un slot `preparing` bloqué ; retirer « ni récupération » ou la qualifier (« sauf les sorties ci-dessous »).
- **M-2 (D-10), V5 l. 392.** L'ordre normatif du protocole dit « authentifier l'identité applicative et consommer le challenge » : l'ordre implicite est inverse du nouveau texte. Proposer « consommer le challenge à la lecture de la première requête, puis authentifier l'identité applicative ».
- **M-3 (D-30), V5 l. 57-58 et 215.** Le préambule dit encore « rollback post-installation », terme que D-30 a précisé. Ajouter « une fois l'installation tentée » ou renvoyer au §4.5.
- **M-4 (style), V5 l. 1681-1682, 1722-1723 et ROT dernière ligne du diff (l. ~3852).** Lignes plus longues que le reste du document (non re-justifiées après remplacement). Re-justifier à la largeur du document.
- **M-5 (D-17), V5 l. 1604-1613.** Le texte ordonne « retire du plan de données puis révoque » sans dire qu'un rollback en vol ne peut pas recréer le pair dans l'intervalle ; la phrase « Aucun rollback antérieur ne peut recréer le pair » le couvre, mais renvoyer à la garde de génération (priorité 5) lèverait le doute.
- **M-6 (D-10), V5 l. 2433.** « Tout échec produit un unique `rejected` » n'est pas touché ; avec le challenge en tête, préciser que cela vaut aussi pour un challenge absent ou consommé (déjà couvert par l. 887, pas de défaut) : à laisser tel quel si le responsable juge la précision superflue.
