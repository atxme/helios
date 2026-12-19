# Revue distincte du suivi de contrat B61

Portée : `docs/specification/NEGOCIATION-DE-CLE-V5.md`, commits 82a9d2da (D-17), 1d6371b0 (N-1), 27e6b594 (D-56). Code lu : `key_negotiation/transaction.rs`, `orion-core/src/backend/{negotiation,slot_renewal,wireguard,dryrun}.rs`. ADR-005 non touché, non contredit.

## Verdicts

- Conformité à la demande : ✅ (les trois points sont traités, aucune garantie affaiblie, aucune promesse que le code ne tient pas)
- Qualité : à corriger avant fusion (1 Important, 3 Mineurs). Aucun Critique.

## D-17 (l. 1584-1589) : ✅

Le texte colle au code : `retire_removed` enregistre la marque `retired` à la publication, de façon synchrone (pas de verrou de transaction) ; `settle_admission` est appelé en première action de chaque section qui agit sur un slot et révoque d'abord le slot (cache effacé) si la marque est posée, même si le pair est réadmis ; `revoke_unadmitted` règle aussi les marques restantes. « jamais la baseline de l'ancienne admission » est conservé. Rien n'est affaibli au regard de l'invariant « une réadmission repart d'un slot vide » : la garantie observable (avant toute requête servie) est celle du code. Aucune décision propriétaire nécessaire sur ce point.

Réserve de lecture : la parenthèse « (au plus tard au balayage suivant) » placée après « avant que toute requête… soit servie » se lit comme une borne sur la requête. Elle borne en fait le cas sans requête. Voir M1.

### Important

I1. Contradictions résiduelles avec §11.1 priorité 1, non retouchées :
- l. 1626-1630 : « Cette révocation a lieu à la publication de la configuration qui retire le pair, donc avant toute réadmission ; une section ou un balayage qui constate ensuite le retrait n'a plus rien à révoquer. » C'est exactement la formulation que D-17 corrige : la révocation n'a pas lieu à la publication, et la section ou le balayage suivant fait précisément la révocation.
- l. 168-170 (encadré) : « la révocation faite par la publication de la configuration qui retire le pair ».
Le texte neuf (l. 1584-1588) et ces deux passages se contredisent dans le même fichier. Proposition pour l. 1626-1630 : « Le retrait est enregistré à la publication de la configuration qui retire le pair ; la révocation du slot a lieu avant que toute requête de ce pair soit servie, donc avant toute réadmission effective. » Proposition pour l. 168-170 : « Ces deux contrôles réalisent la révocation que la publication de la configuration qui retire le pair enregistre ([§11.1]…, priorité 1). » La lettre de la tâche limitait le périmètre à l. 1584-1588 : à trancher par le coordinateur (petit commit supplémentaire ou hors périmètre noté).

### Mineur

M1. l. 1586-1588 : proposer « avant que toute requête de ce pair soit servie, ou, faute de requête, au plus tard au balayage de récupération suivant, de sorte qu'un retrait suivi d'une réadmission repart d'un slot vide même sans négociation ni balayage entre les deux. » (évite la lecture « le balayage borne la requête »).
M2. l. 1589 : la ligne fait 88 caractères (« même sans négociation ni balayage entre les deux. À la réservation d'une préparation, le »), alors que le paragraphe est calé à 80. Le paragraphe n'a pas été reflué après la réécriture ; reflux à refaire sur l. 1584-1594.

## N-1 (l. 1720-1722, formule finale de la puce Orion) : ✅

« « Aucun handshake », pair fixé avec le candidat posé, admet le premier handshake non nul » : formule exacte, sens inchangé, puce rewrappée sans ligne courte irrégulière. Rien à signaler.

## D-56 (§11.2 puce Orion l. 1702-1722, §13 étape 8 l. 2519-2524) : ✅

Fidélité au code : pose qui recrée le pair, `Never` sans relevé (hors Linux et `rekey_peer` / renouvellement, `record_pose_reference(Never)` dans dryrun) ; Linux, relevé juste après `configure_interface`, avant routage et DNS ; erreur de lecture ou absence de pose donne `Unknown`, qui échoue (`wait_for_new_handshake`). Jamais de valeur non nulle arbitraire, jamais de handshake antérieur ou à l'ancien PSK : conservé. Formulation neutre vis-à-vis des plateformes (« (re)crée », « mis à jour en place »), sans citer Linux/Windows. Cohérence : puce gateway inchangée et compatible ; §13 étape 8 reprend la même règle ; le paragraphe « Un handshake apparu après la pose… » reste vrai.

### Mineur

M3. Incohérences de vocabulaire avec le nouveau modèle « établie à la pose » :
- l. 1695 : « Elle est relevée ainsi des deux côtés. » Côté Orion elle est parfois établie sans relevé. Proposition : « Elle est fixée ainsi des deux côtés. »
- l. 1688-1690 : « la référence qu'Orion relève lui-même » → « la référence qu'Orion établit lui-même ».
- l. 1707 : « Il en va de même pour le renouvellement de slot : le renouvellement recrée le pair… » est redondant et « de même » est ambigu (même règle que le cas recréé ? que le cas relevé ?). Proposition : « Le renouvellement de slot suit le cas du pair recréé : il recrée le pair, la référence est « aucun handshake » à la pose. »
- l. 1702 « jamais ailleurs » : correct mais fort ; « et pas plus tard » dirait la même chose sans ambiguïté sur le pair pas encore fixé (référence inconnue).

## Style, ancres

Français et termes cohérents avec le fichier. Ancres touchées (#112-ordre-des-opérations-au-commit, #111-états-gateway) résolvent vers §11.2 et §11.1. Pas de renvoi pendant.

## Décompte

Critique 0 · Important 1 (I1) · Mineur 3 (M1-M3, M2 = typographie).
