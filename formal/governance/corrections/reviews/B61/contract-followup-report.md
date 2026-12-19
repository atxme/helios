# B61 contract follow-up
Fichier : docs/specification/NEGOCIATION-DE-CLE-V5.md (seul fichier touché), branche fix/formal-lot5.
Commits : 82a9d2da (D-17), 1d6371b0 (N-1), 27e6b594 (D-56).
- D-17 (§11.1, ~l.1584) : 5 lignes. Avant : slot révoqué et cache effacé « au plus tard à la publication ». Après : retrait enregistré à la publication ; slot révoqué et cache effacé avant toute requête du pair servie (au plus tard au balayage suivant) ; retrait puis réadmission repart d'un slot vide sans négociation ni balayage. « jamais la baseline de l'ancienne admission » conservé.
- N-1 (§11.2, ~l.1708) : « pair fixé et aucune valeur enregistrée » -> « pair fixé avec le candidat posé » ; puce rewrappée (2+/3-).
- D-56 (§11.2 puce Orion, 17+/11-, et §13 étape 8, 3 lignes) : référence établie à la pose : pair recréé -> « aucun handshake » sans relevé ultérieur ; sinon relevée juste après la pose ; renouvellement de slot idem (recrée le pair) ; inconnue fait toujours échouer ; jamais une valeur non nulle arbitraire, ni handshake antérieur à la pose / ancien PSK. Neutre vis-à-vis des plateformes.
- Ancres : aucun lien modifié ; liens touchés vers #112-ordre-des-opérations-au-commit, #111-états-gateway, vérifiés contre les titres §11.1/§11.2 (existent). Arbre propre.

## Ronde de correction 1
Base 22808aa7. Commits : D-17 (alignement §11.1 priorité 1, encadré amendement 2026-10-19, M1, M2) et D-56 (M3).
- I1 : encadré (~l.168) « réalisent la révocation que la publication ... enregistre » ; priorité 1 : retrait enregistré à la publication, révocation avant toute requête servie.
- M1 : « avant que toute requête ... soit servie ou, faute de requête, au plus tard au balayage de récupération suivant ». M2 : paragraphe reflué à 80 colonnes.
- M3 : « établit » (§11.2 intro), « fixée » (règle de l'état initial), « et pas plus tard », phrase « de même » remplacée par « suit le cas du pair recréé ».
- Ancres : aucune modifiée ; #111-états-gateway conservée.
