# B62 : relecture du classement de D-132 à D-138

Date : 2026-12-24. Fiches `a_classer`, relues en lecture seule sur `main` `66072580` (rien compilé ni exécuté : « confirmé » veut dire confirmé par lecture). Chemins sous `crates/`. NEG = `docs/specification/NEGOCIATION-DE-CLE-V5.md`, ROT = `docs/specification/ROTATION-CERTIFICATS.md`.

| Fiche | Verdict sur le constat | Disposition retenue | Gravité |
|---|---|---|---|
| D-132 | confirmé ; gravité à baisser | `code+contrat` | faible |
| D-133 | partiellement exact | `code+contrat` | moyenne |
| D-134 | partiellement exact | `code` | faible |
| D-135 | confirmé, plus large (CA TLS cliente aussi) | `code+contrat` | élevée |
| D-136 | partiellement exact : effet mal décrit | (1) `code` ; (2) `escalade` | (1) moyenne ; (2) élevée |
| D-137 | confirmé | `code+contrat` | faible |
| D-138 | confirmé ; correction proposée incomplète | `escalade` | faible |

## D-135
- **Chemin.** L'opérateur dépose la transition chez Astra et l'installe sur la gateway, qui ne pose que la candidate (`aether/src/certificates/state/gateway_identity.rs:538-576` ;
  `ca_epoch` ne bouge qu'à `not_after`, `:579`). `stale_fields` (`heliosd/src/certificates/mod.rs:191`) ne compare que les valeurs en service ; `trust_update.rs:212` répond « à jour » sans
  consulter la file ni Astra. Astra ne pousse rien (aucun appelant de `distribute`) et n'offre la transition qu'avant `activation_at` (`astra/src/distribution.rs:291`). Même chose pour la CA
  TLS (`state/client_identity.rs:76-86`, `distribution.rs:332`).
- **Autre déclencheur.** Orion n'interroge qu'une fois par connexion (`orion-engine/src/service/connection.rs:185-191`) ; ni le renouvellement ni §12.5 n'apportent d'ancre ; `apply_document`
  (ROT §8.4) n'a aucun appelant dans Orion. La transition n'arrive que par accident : autre champ en retard (nouvelle délégation installée sur la gateway) ou `revocation_epoch` non nul (D-128).
- **Poste qui l'a manquée.** À `activation_at`, rien ne casse : feuille gateway et PSK sont inchangés, la confiance repose sur les empreintes. Après `not_after`, il est « en retard » pour
  toujours : Astra a oublié la transition, `503` à chaque connexion. Il se connecte encore, mais ne peut plus vérifier ce que signe la nouvelle CA : transition d'identité gateway (il perdra
  la gateway), révocations (jamais offertes, `distribution.rs:320`), délégation donc renouvellement. ROT §9.2 : pas de réparation ; reste le ré-enrôlement. **Gravité élevée confirmée** : tout
  le parc d'un domaine sans révocation de gateway.
- **Correction la plus sûre.** Gateway seule, rien sur le fil : quand une candidate `CA-PQ` ou CA TLS est posée et `now < activation_at`, traiter un poste « à jour » comme pour D-128 (file,
  puis Astra, borne par poste). Conditions : la clé du cache porte aussi les empreintes des candidates, sinon une rotation installée dans la minute attend ; Astra muette donne `503`, jamais
  « à jour » ; rien ne change sans rotation. Piège : un poste qui a déjà la candidate la reçoit de nouveau ; elle doit rester sans effet (`AlreadyPresent`, vu pour les deux CA), à essayer avec
  une révocation dans le même lot. Ne pas distribuer après `activation_at`. Texte : ROT §8.1.1.
- **Limite restante, à écrire.** Un poste connecté sans interruption ou absent pendant toute la préparation (7 jours par défaut) manque la rotation.
- **Essai minimal** (`heliosd`, `certificates/tests.rs`) : `revoking_gateway(0, one_transaction())` avec une ancre signable comme `service_with_known_anchor` ; `install_ca_transition` de
  `ca_pq_transition_within` (fenêtre future) ; `poll_current`. Aujourd'hui `asked() == 0` sans manifeste ; attendu 1. Variante `client_tls_ca_transition`. Côté Astra,
  `past_the_activation_the_transition_is_no_longer_offered` existe déjà.

## D-136
- Balayage confirmé : `retained_until` rend `None` pour un abandon (`astra/src/registry/transitions.rs:578-588`, `:374-379`, et `:290` au dépôt suivant).
- **Aucune ancre préparée n'est gardée à tort** : l'abandon n'est admis qu'avant publication, et Astra ne sert que le publié (`distribution.rs:346`). Aucun poste ne l'a reçue.
- **(1) Effet réel du balayage.** La garde qui interdit de publier une transition abandonnée lit le tombstone (`transitions.rs:492-510`). Balayé, la transition (conservée, non publiée) redevient
  publiable ; la marque est écrite avant le relais (`astra/src/door/mod.rs:883-915`). Des postes pourraient l'installer avant `activation_at` puis la promouvoir à `not_after`
  (`promote_if_due` n'exige pas `published`) et perdre la gateway. Il faut un `publish` explicite de l'opérateur. Correction : conserver le tombstone au moins jusqu'au `not_after` de la
  transition qu'il nomme, sans champ nouveau ; compter sa place (`MAX_STORED_TRANSITIONS`). Essai : dépôt, abandon, balayage, publication refusée.
- **(2) Plus grave, indépendant du balayage.** Après un abandon, la gateway est à la décision N+1, les postes à N. La transition suivante porte N+2, offerte seulement aux postes à N+1 ;
  l'abandon aussi (`distribution.rs:350-381`), et `apply_abort` exige la candidate (`orion-core/src/certificates.rs:440-446`). Aucun poste ne suit la rotation suivante : parc coupé à sa
  promotion. Limite écrite (ROT §12.3, `distribution.rs:52-55`) mais contraire à ROT §6.3. Ouvrir une fiche séparée.
- **Question** : « Orion doit-il accepter un tombstone signé `CA-PQ` sans détenir la transition annulée et avancer sa seule décision (amendement de §6.3, Orion à jour avant tout abandon), ou
  faut-il interdire l'abandon tant que ce chemin n'existe pas ? »

## D-132, D-133, D-134 (Orion)
- **D-132.** Confirmé, déjà en partie écrit au §12.2. **Faible même si la gateway a validé** : elle retire son slot à sa propre limite (SRS-PSK-013), le PSK gardé ne transporte rien au-delà ;
  il reste un écart à SRS-PSK-053. Correction : donner au candidat sans reçu sa propre échéance depuis la pose, puis `pose_unshared_key`. Pièges : pas de retrait immédiat (la gateway a pu
  valider ; sous Linux l'ancien chemin peut servir), jamais `down()` ni remise d'un ancien PSK, ne pas écraser une pose postérieure. Réécrire les « restes connus » du §12.2.
- **D-133.** Enchaînement et silence confirmés (`backend/controller.rs:1022-1028` : la garde `<` empêche d'atteindre le message de `:1132`). **Inexact pour une coupure ordinaire** : avec un reçu
  vérifié et rien de posé, il n'y a qu'un essai §12.5 puis `Failed`. L'enchaînement exige un reçu qui ne prouve plus. Chaque essai fait déjà 3 négociations à 11 s (`negotiation.rs:33,42`).
  Espacer les essais 2 et 3 **ne contredit aucun délai** : NEG §11.4 fixe l'écart entre tentatives, §12.5 aucun entre essais. Conditions : premier essai immédiat (« moins de trois minutes »),
  budget de 3 inchangé (SRS-PSK-050), attente par instant et non par sommeil dans le sondage, message au dernier échec.
- **D-134.** Déconnexion : le moteur arrête d'abord le sondage (`orion-engine/src/service/connection.rs:312-319`), sans attendre sa fin. Connexion : l'ancien sondage n'est arrêté qu'après
  `controller.connect` (`:259`, `:292-297`) et rien ne sérialise deux `connect` (`controller.rs:758`, `:1564`) : la réparation de l'ancien profil peut remplacer celle demandée. Correction :
  verrou de cycle de vie tenu par `connect` et `disconnect` ; la réparation relève l'époque du plan de données avant de lire le reçu et la revérifie sous ce verrou. Piège : interblocage
  (`renegotiate` appelle `connect`).

## D-137 et D-138
- **D-137.** Confirmé (`heliosd/src/certificates/trust_update.rs:245`). Borner par poste le nombre de relais par minute (quelques-uns, pas un), refus `503`, jamais « à jour » ; ne pas
  indexer sur `base_state_fingerprint`, que le poste choisit. Fragments déjà en file non comptés. Mettre à jour la limite du §8.1.1.
- **D-138.** Limite confirmée et écrite au ROT §4.2 (`orion-core/src/certificates.rs:475-500`, `aether/src/certificates/state/ledger.rs:35`). La correction proposée **ne couvre pas la purge**
  (feuilles absentes du registre) sauf à admettre aussi les feuilles expirées. Pas d'affaiblissement du retour arrière : rien n'est écrit, aucun compteur ne recule, et qui retient l'objet
  obtient déjà ce résultat. Mais elle remplace « tout autre objet d'époque inférieure reste un rollback », règle normative : décision du responsable, oui.

## Questions au responsable
1. D-136 (2) : la question ci-dessus.
2. D-138 : « ROT §4.2 peut-il tenir pour sans effet une révocation d'époque inférieure, vérifiée sous l'ancre courante, dont chaque feuille est déjà au registre ou expirée ? » (à poser avec D-130).

## Ordre de correction recommandé
1. D-135 seul et d'abord ; D-137 dans le même lot (même fonction, même borne, même §8.1.1).
2. D-136 (1), lot Astra séparé et court ; poser la question (2) dès maintenant.
3. Lot Orion unique D-134, puis D-133, puis D-132 : la sérialisation d'abord, les deux autres s'appuient dessus.
4. D-138 après réponse, avec D-130.

## Non vérifié
Aucun essai, aucune course reproduite ; réimport d'un profil sur un magasin de confiance existant comme réparation de D-135 ; absence d'import hors ligne dans Orion déjà consignée ou non ;
publication après abandon de bout en bout ; code Windows ; refus opérateur d'une double révocation.
