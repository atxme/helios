# B62, vague 13 : relecture de D-135 et D-137

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-135`, parti de `main` `66072580`. Ce
fichier résume les verdicts et sert de source aux fiches D-142 à D-144.
Régression complète sur `main` `01ce5f1f` : 32 étapes, code de retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-135` | D-135, D-137 | approuvé avec réserves ; ronde 2 contre-relue : approuvé avec réserves (mineures) ; ronde 3 (deux essais du relecteur, une limite au contrat, un commentaire) non relue |

## D-135

- Reproduit avant correction pour les deux autorités (CA-PQ et CA TLS
  cliente) : la gateway ne demandait rien à Astra pour un poste à jour
  pendant une rotation en préparation.
- La gateway relaie maintenant pour un poste à jour quand son registre porte
  une candidate avant son `activation_at`, ou quand son époque de révocation
  est non nulle ; sinon aucun relais. Aucun format ne change.
- Chaîne en aval jouée par un essai temporaire du relecteur (vrai
  `distribution::prepare` d'Astra, vraie application par Orion) : les deux
  rotations sont offertes à un poste à jour, posées, puis activées à
  `not_after`. Non joué : gateway, Astra et Orion ensemble en HTTP.
- Important, antérieur, reproduit : si le même lot porte une révocation de
  gateway dont l'époque saute, Orion rejette le lot entier, rotation comprise
  (D-130) ; un poste neuf peut alors manquer l'ancre sans réparation. Écrit au
  §8.1.1 ; la priorité de D-130 remonte.
- Important, antérieur, par lecture : Orion n'interroge qu'une fois par
  connexion ; une préparation dure 7 jours par défaut ; un poste resté
  connecté manque la rotation. Fiche D-142.
- Restes écrits au contrat : installation par la gateway à `activation_at` ou
  après (parc entier) ; aucune réparation après `not_after`.
- Mutations : 11 sur 11.

## D-137

- Le chemin « en retard » est borné, par poste, à trois relais par fenêtre
  fixe d'une minute (une seule entrée par poste, quel que soit l'état
  déclaré). La première consigne du coordinateur disait un seul relais ;
  corrigée en ronde 2 sur la recommandation du relecteur (réponse perdue puis
  reconnexion ; poste servi « en retard » puis « à jour »).
- Ajout de l'implémenteur en ronde 2, jugé juste : seul le dernier relais
  engagé décide de l'issue ; un ancien succès ne couvre pas l'échec du
  dernier. Aucun appel à Astra sous verrou. Un poste hostile ne dépasse pas
  trois relais par fenêtre (par lecture et essais).
- Limite écrite au §8.1.1, par lecture, non jouée : deux sessions du même
  poste sur des bases différentes ; le relais le plus ancien peut remplacer la
  transaction en file, et la session la plus récente reçoit « à jour » ou
  `503` jusqu'à sa connexion suivante.
- Mutations de la ronde 2 : trois survivantes, couvertes en ronde 3 par deux
  essais du relecteur.

## Constats hors périmètre

- D-143, par lecture : la rotation de la clé de service d'Astra n'est ni
  produite ni distribuée (`select_objects` sans branche
  `AstraServiceKeyTransition`, aucun producteur dans `astra-operator`),
  contrairement à ce qu'annonce la spécification.
- D-144, gravité proposée faible : aucune alerte quand la gateway installe
  une candidate à `activation_at` ou après.
