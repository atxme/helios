# B62, vague 10 : relectures de D-113, D-120 et D-121

Date : 2026-12-24. Coordinateur : Fable. Lots écrits par des implémenteurs et
relus par des agents distincts, sur `fix/formal-D-113` et `fix/formal-D-120`,
partis de `main` `a7041291`. Ce fichier résume les verdicts et sert de source
aux fiches D-132 à D-134. Régression complète sur `main` `ad203b51` : 32
étapes, code de retour 0.

## Verdicts

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-113` | D-113 | approuvé avec réserves ; réserves corrigées en ronde 2, non relue |
| `fix/formal-D-120` | D-120, D-121 | approuvé avec réserves, puis approuvé avec une réserve de contrat, corrigée par le coordinateur |

## `fix/formal-D-113`

- Au commit qui relève le plancher, les deux épingles (TLS, PQ) que porte
  `network.toml` sont comparées à celles lues sur le pair courant sous le même
  verrou que la décision de confiance. Avant, seule la présence d'une épingle
  PQ était testée.
- Important, introduit par le lot et reproduit par le relecteur : la mémoire
  était relevée avant l'attente du verrou du registre ; une annulation à cet
  endroit laissait la mémoire à `ml_kem` et le fichier à `static_psk`.
  Corrigé en ronde 2 (verrou pris avant), avec un essai vu échouer.
- Refus à tort : aucun trouvé. Le contrôle ne joue qu'au premier relèvement du
  plancher ; une épingle écrite dans une autre casse rend déjà le fichier
  invalide ; le prédicat de l'exception D-78 est celui de la publication.
- Verrous : l'ordre configuration puis registre existait déjà ; aucun chemin
  trouvé dans l'ordre inverse (par lecture).
- Limite écrite au §11.2 : quand le plancher n'a pas à monter, le fichier
  n'est pas lu. Gravité jugée faible par le relecteur (le pair retiré l'est
  par l'orchestrateur, son slot révoqué, son PSK purgé) ; écart de
  traçabilité avec SRS-PSK-057.
- Mutations : cinq sur six détectées en ronde 1 ; l'essai manquant est ajouté
  en ronde 2 et échoue seul sous la mutation.
- À signaler au responsable, non modifié : `docs/engineering/RTM.md` lignes 267
  et 579, et ECA-40 dans `ECARTS.md`, disent encore que le code ne compare pas.
- Non vérifié : l'annulation par le vrai plafond de durée de connexion
  (simulée), un refus de publication de bout en bout, aucun essai sur cible ;
  la ronde 2 n'a pas été relue par un tiers.

## `fix/formal-D-120`

- D-120 : `up` n'est plus annoncé sans commit vérifié après `Failed` (ancien
  reçu, reçu repointé, reçu `Unconfirmed` d'un renouvellement, restauration
  refusée avant ou après la pose). Les cinq défauts de D-120 et D-121 ont été
  reproduits avant correction.
- Important, coût non déclaré de la ronde 1, reproduit par le relecteur : un
  tunnel dont la gateway avait annulé le candidat restait mort, sans
  réparation. Corrigé en ronde 2 : depuis `Failed`, avec un reçu non échu qui
  ne prouve plus le PSK du pilote, Orion renégocie dans la limite du budget
  §12.5 ; rien sans reçu, ni lien perdu, ni budget épuisé.
- L'essai de bout en bout de la ronde 2 prouve un commit vérifié contre une
  gateway de test locale ; signé d'une mauvaise clé, il échoue.
- Quatre assertions existantes passent de `Failed` ou `Up` à `Connecting` ;
  aucune n'est affaiblie selon le relecteur. Une restauration partielle ne
  rend plus `up` : elle renégocie. La condition « réussie ou partielle » de
  `B62-classement-7.md` est amendée en ce sens.
- D-121 : pas de masquage durable (fenêtre de 15 s) ; budget rendu seulement
  sur `Up` sans négociation ; aucun chemin trouvé qui réinscrit l'ancien pair
  sur un nouveau.
- Mutations : 14 sur 15 en ronde 1 (essai ajouté), 11 sur 12 en ronde 2 ; la
  survivante ne révèle pas de trou (la borne est tenue par `renegotiate`).
- Réserve de contrat : le §11.4 disait encore que l'utilisateur doit toujours
  se reconnecter après trois échecs ; corrigé (`d4283cc8`).
- Restes mis en fiche : D-132 (PSK sans reçu donc sans échéance côté Orion),
  D-133 (budget épuisé : `Failed` jusqu'à une reconnexion manuelle, sans
  message), D-134 (`connect` du sondage non sérialisé avec l'utilisateur).
  Sous Linux en tunnel complet, la réparation part elle aussi dans le tunnel
  mort : rattaché à D-119.
- Non vérifié : réseau réel, noyau, WireGuard-NT, code Windows (non compilé) ;
  la déconnexion pendant une réparation (lecture seule) ; la fréquence d'une
  confirmation perdue (lecture).
