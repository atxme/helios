# B62, vague 11 : relecture de D-124 et D-128

Date : 2026-12-24. Coordinateur : Fable. Lot écrit par un implémenteur et relu
par un agent distinct, sur `fix/formal-D-124`, parti de `main` `f18f09dd`. Ce
fichier résume le verdict et sert de source aux fiches D-135 à D-138.
Régression complète sur `main` `66072580` : 32 étapes, code de retour 0.

## Verdict

| Lot | Fiches | Verdict |
|---|---|---|
| `fix/formal-D-124` | D-124 (points 1 et 2), D-128 | approuvé avec réserves pour chacune ; réserves (mineures) corrigées en ronde 2, non relue |

## D-124

- Orion tient pour sans effet un objet identique déjà inscrit à son registre
  local, d'époque inférieure ou égale ; il ne rejette plus le lot. Le registre
  reconnaît l'objet par `revocation_fingerprint` (champ existant) ; aucun
  contenu persistant nouveau.
- Affaiblissement : non, selon le relecteur. L'objet reconnu ne provoque
  aucune écriture, n'avance aucun compteur, ne touche aucune épingle ;
  l'empreinte couvre l'objet signé entier, signature comprise ; seul un objet
  déjà vérifié est inscrit ; identité et portée sont contrôlées avant. Après
  une rotation CA-PQ, l'objet déjà inscrit est reconnu par sa seule empreinte.
- Astra n'offre plus une révocation dont le `ca_epoch` n'est pas celui de la
  requête signée ; c'est la condition même de la vérification côté poste. Une
  révocation de l'ancre sortante non reçue avant la bascule n'est plus jamais
  distribuée (comme avant ; écrit au §10.2). D-116 intact.
- Limite arbitrée par l'implémenteur et confirmée : l'empreinte de
  l'avant-dernière révocation est perdue si la suivante renomme toutes ses
  feuilles, ou après purge ; le lot est alors de nouveau rejeté jusqu'à
  l'expiration des feuilles. Jugé quasi inatteignable avec l'outillage (par
  lecture : l'opérateur refuse de révoquer deux fois). Fiche D-138.
- Le saut d'époque reste refusé (D-130, décision du responsable en attente).

## D-128

- Quand `gateway.revocation_epoch` est non nul, la gateway interroge Astra
  même pour un poste à jour, au plus une fois par poste, par minute et par
  époque ; l'entrée n'est créée qu'après signature vérifiée et poste admis.
  La requête sur le fil ne change pas.
- Disponibilité : sur `503` (Astra injoignable), Orion n'écrit qu'un
  avertissement ; tunnel intact, renouvellement lancé ensuite. Le relecteur
  recommande de garder `503` (« à jour » mentirait).
- Avec D-128, un poste à jour qui n'a jamais vu l'époque 1 reçoit la seule
  époque 2 et rejette le lot, sans écriture (D-130) : sans aggravation selon
  le relecteur, ces postes ne recevaient rien avant.
- Limites écrites au §8.1.1 : `revocation_epoch` ne revient jamais à zéro,
  donc le relais continue après l'expiration des feuilles ; le chemin « en
  retard » n'est pas borné (fiche D-137).

## Mutations et résultats

- 13 mutations sur 14 détectées ; l'essai manquant est ajouté en ronde 2
  (`a_current_peer_is_not_told_so_when_the_transaction_is_refused`).
- Suites passées chez le relecteur : `aether`, `orion-core`, `astra`,
  `heliosd`, `helios-api`, `helios-provisioning`.
- Non vérifié : aucun essai de bout en bout Astra, gateway, Orion ; la ronde 2
  n'a pas été relue par un tiers.

## Constats hors périmètre, par lecture, non reproduits

- D-135, gravité proposée élevée, antérieur : pendant la préparation d'une
  rotation CA-PQ, `ca_epoch` ne change qu'à `not_after` ; les postes sont
  « à jour » (`heliosd/src/certificates/mod.rs`, `stale_fields`) et la
  gateway ne leur relaie pas la nouvelle ancre ; Astra ne l'offre plus après
  `activation_at`. D-128 ne le corrige que par accident (époque de révocation
  non nulle). À reproduire avant classement.
- D-136, gravité proposée moyenne : un abandon de transition
  (`GatewayTransitionAbort`) n'a pas de fenêtre et le balayage d'Astra le
  supprime toutes les 2 s (`astra/src/registry/transitions.rs:374-379`,
  `astra/src/daemon.rs:49`) : il n'est presque jamais distribué.
