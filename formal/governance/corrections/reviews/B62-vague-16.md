# B62, vague 16 : relectures de D-142 et D-144

Date : 2026-12-25. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct (rondes 1 et 2), sur `fix/formal-D-142`, parti de `main`
`5815a2ae`. Ce fichier résume les verdicts et sert de source aux fiches D-150
et D-151. Régression complète sur `main` `89185feb` : 32 étapes, code de
retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-142` | D-142 | approuvé avec réserves, puis approuvé ; ronde 3 (deux essais demandés, une variante d'erreur typée) non relue |
| `fix/formal-D-142` | D-144 | approuvé avec réserves ; à corriger (une phrase) ; phrase du relecteur posée en ronde 3 |

## D-142

- Orion interroge sa gateway sur la confiance au premier `up`, puis toutes
  les 6 h moins 0 à 10 min tant que le tunnel est `up` ; sur `503`, échec de
  transport ou état de base déplacé : reprises à 5, 15 puis 60 min, puis
  retour à la période. Rien ne change sur le fil. Un avertissement par
  épisode ; « 0 objet » reste en `debug`.
- La tâche s'arrête à `Down`/`Failed`, à la déconnexion et à une nouvelle
  connexion ; elle repart au `up` suivant. Pas de tâche double ni orpheline
  (essai du relecteur sur le vrai sink). Une course étroite au changement de
  profil, trouvée par lecture, est fermée en ronde 2 (ancien sondage arrêté
  d'abord, une génération par connexion).
- Magasin de confiance : aucun verrou n'existait ; verrou de processus ajouté,
  chaque modification relit le fichier sous verrou ; tous les écrivains y
  passent ; pas d'`await` sous verrou. Il ne vaut que dans un processus (un
  seul écrit en livraison).
- But atteint : une rotation préparée en session est posée sans reconnexion
  (boucle sur horloge simulée ; application avec le vrai
  `verify_and_apply_transaction`) ; les deux moitiés ne sont pas chaînées dans
  un seul essai.
- Invite à l'utilisateur : aucune, par lecture (clé PQ du poste lue d'un
  fichier, DPAPI sans interface sous Windows). Sous Linux et macOS hors mode
  d'essai, l'interrogation n'est pas lancée (un profil Helios n'y atteint pas
  `up`). Session verrouillée sous Windows : non vérifié.
- Défaut antérieur trouvé par le relecteur, reproduit et corrigé en ronde 2 :
  un renouvellement de certificat ouvert avant une activation vérifiait le
  grant sur sa copie ancienne du magasin et échouait jusqu'au redémarrage. Le
  magasin est relu avant la vérification ; jugé sûr (une ancre retirée reste
  refusée).
- Mutations : 9 sur 13 en ronde 1 ; les survivantes non équivalentes sont
  tuées en rondes 2 et 3.

## D-144

- Sans champ nouveau : l'écran d'Orion prévient avant une installation à
  `activation_at` ou après, et garde après l'installation un avis conditionnel
  tant que la cérémonie reste affichée. Un avis persistant après fermeture
  demanderait un champ nouveau : non fait.

## Restes

- D-150 : reçu de renouvellement signé sous la feuille suivante entre
  `activation_at` et `retire_active_at`, refusé par Orion (par lecture).
- D-151 : renouvellement en erreur gardé jusqu'au redémarrage ; `promote_due`
  hors verrou ; verrou entre processus.
- Non vérifié : backend, DPAPI et gateway réels ; veille réelle ; écran en
  conditions réelles.
