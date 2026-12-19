# Re-revue, ronde de correction 1 (B61, suivi de contrat)

Portée : diff 22808aa7..fcd55d2f (4b8bd098 D-17, fcd55d2f D-56), un seul fichier, 18 lignes.

## Verdicts

- I1 : ADDRESSED. Les deux passages contradictoires sont réécrits.
  - Encadré l. 169-170 : « Ces deux contrôles réalisent la révocation que la publication de la configuration qui retire le pair enregistre ».
  - §11.1 priorité 1, l. 1628-1631 : « Le retrait est enregistré à la publication … ; la révocation du slot a lieu avant que toute requête de ce pair soit servie, donc avant toute réadmission effective. » La phrase « une section ou un balayage … n'a plus rien à révoquer » a disparu (grep « rien à révoquer » : 0 occurrence).
  - Grep « publication » / « balayage » / « retrait » sur tout le fichier : les seules occurrences liées au retrait de pair sont l. 168-170, 1585-1589 et 1628-1631. Toutes disent « enregistré à la publication », la révocation étant faite avant requête ou au balayage. Aucune ne dit que la révocation elle-même a lieu à la publication. Les trois passages sont cohérents entre eux.
- M1 : ADDRESSED. l. 1586-1589 : « avant que toute requête de ce pair soit servie ou, faute de requête, au plus tard au balayage de récupération suivant ». Le balayage ne borne plus la requête.
- M2 : ADDRESSED. Paragraphe reflué ; aucune ligne de 1584-1594 ne dépasse 80 colonnes.
- M3 : ADDRESSED, avec une remarque de forme (Mineur nouveau, ci-dessous).
  - « relevée » devient « fixée » (règle de l'état initial) et « établit » (intro §11.2) : cohérent avec l'établissement à la pose.
  - « Il en va de même… » devient « Le renouvellement de slot suit le cas du pair recréé : il recrée le pair, la référence est « aucun handshake » à la pose. » L'ambiguïté est levée.
  - « jamais ailleurs » devient « et pas plus tard » : la garantie est conservée, voir ci-dessous.

## Analyse M3 : « et pas plus tard » garde-t-il la garantie ?

La garantie visée : pour un pair recréé, la référence n'est jamais prise avant la pose ni après la pose. Après la pose : exclu explicitement (« et pas plus tard », « sans relevé ultérieur », « juste après la pose … avant d'attendre le handshake de preuve »). Avant la pose : « est établie à la pose » la fixe à cet instant, et le texte voisin l'exclut explicitement : « Un pair déjà fixé avec l'ancien PSK ne suffit pas : tant que le candidat n'est pas posé, la référence est inconnue » et « Tant que le pair n'est pas fixé, elle est inconnue aussi ». Une référence inconnue fait échouer la preuve, et la prohibition d'une valeur non nulle venant d'un handshake antérieur ou à l'ancien PSK est inchangée. Aucune dérive de sens : la borne « avant » est portée par « à la pose » et par ces deux phrases, la borne « après » par la nouvelle formule. Pas d'Important.

## Nouveaux problèmes (diff de correction uniquement)

- Mineur 1 : l. « - Orion : la référence est établie à la pose du candidat, et pas plus tard. Quand » fait 81 colonnes (paragraphe calé à 80). Typographique.
- Mineur 2 : « et pas plus tard » seul est asymétrique : il n'écarte littéralement que « plus tard » ; la borne « pas avant » repose sur « à la pose » et sur les phrases suivantes. Suggestion facultative : « à la pose du candidat, ni avant ni après. » Non bloquant.
- Reste hors diff, non traité : l. 1663 et 1679 parlent de « référence relevée » dans le contexte gateway, où le relevé est bien la règle ; correct. §13 étape 8 (l. 2521-2524) « établie à la pose … relevée juste après la pose » : cohérent.

Ancres : aucune modifiée (#111-états-gateway, #112-ordre-des-opérations-au-commit conservées).

## Décompte des nouveaux problèmes

Critique 0 · Important 0 · Mineur 2
