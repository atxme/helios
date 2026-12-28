# B62, vague 46 : relecture d'ECA-67 (seconde moitié de D-196) et de trois commits non relus

Date : 2026-12-28. Relecteur distinct : aucun de ces commits n’est de lui.
Tête relue : `9bf5a063` (branche `docs/verification-formelle-v5`, qui contient
`main` `5e1f968b`, Helios 6.11.35).

**Méthode : par lecture seule.** Aucun `cargo`, aucun essai, aucune mutation :
rien n’a été exécuté que `git` et des recherches de texte. « Établi » veut dire
établi par lecture. Le code d’`astra`, d’`astra-channel`, d’`astra-operator` et
de `heliosd/src/certificates` n’a pas bougé entre `045edb8d` et la tête, numéros
de version exceptés.

Commits lus : `ce581f0c`, `16f01c50`, `cf247051` (intermédiaire, même lot ; ses
écrans et leurs essais en partie seulement), `045edb8d` ; puis `5e6cb7da`,
`f5bd6071`, et la résolution de `d2e54328`.

## Verdict

| Objet | Verdict | Ce qui manque |
|---|---|---|
| D-196, seconde moitié (ECA-67, question 35) | **tenu en partie** : la décision est tenue pour une gateway honnête, sauf deux bords (constats 2 et 3) | une gateway qui ment sur son compteur n’est ni détectée ni dite au contrat (constat 1) |
| `5e6cb7da` | **tenu** | à la tête, la moitié « démarrage » a été remplacée par une autre fonction, à dessein |
| `f5bd6071` | **tenu** | rien |
| `d2e54328`, résolution | **tenu** | rien : la fusion n’a rien perdu |

**D-196 peut passer à `fusionne`**, à condition d’ouvrir une fiche pour le
constat 1 et d’y joindre les constats 2 à 6. Aucun de ces constats n’est une
régression du lot : avant lui, la gateway refusait toute révocation de sa propre
identité.

## A. ECA-67 et D-196, critère par critère

**1. La décision.**

- *Première gardée, seconde refusée* : tenu. Astra refuse à l’ouverture
  (`crates/astra/src/door/resolve.rs:181-197`) puis au dépôt
  (`crates/astra/src/registry/transitions.rs:146-172`), sans regarder le
  contenu : un autre remplaçant ou aucun, c’est le même refus. Deux campagnes
  ouvertes en même temps sont départagées au dépôt.
- *Redémarrage d’Astra* : tenu. Le balayage lit le registre enregistré, pas la
  campagne, qui n’est pas nécessaire au relais (`crates/astra/src/daemon.rs:491-551`).
- *Réponse perdue* : tenu. Le même dépôt est relayé de nouveau ; si la gateway
  a redémarré et le refuse, son compteur le dit appliqué
  (`crates/astra/src/service.rs:1132-1148`, `crates/astra/src/gateway.rs:140-150`).
  L’outil note l’envoi avant de l’envoyer et garde le remplaçant.
- *Gateway injoignable puis revenue* : tenu, sauf si elle a changé d’identité
  entre-temps (constat 2).
- *Même numéro après une rotation `CA-PQ`* : non tenu, limite écrite (constat 3).

**2. Le compteur.** C’est le bon des deux côtés : la gateway annonce
`state.gateway.revocation_epoch` (`crates/heliosd/src/certificates/astra.rs:164`)
et vérifie avec ce même champ (`crates/heliosd/src/certificates/service.rs:361-368`).
Une gateway honnête n’accepte que le numéro suivant : saut, rejeu et numéro du
compteur de décisions sont refusés. Sans compteur annoncé, rien ne s’ouvre.
Astra, elle, croit la gateway sur parole : constat 1.

**3. Garanties, échec fermé, journaux.** Aucune vérification n’est retirée :
signature, ancre, domaine, campagne et numéro sont contrôlés comme avant. Un état
illisible n’envoie rien. Aucun secret dans les journaux ajoutés ; un texte venu
de la gateway peut y entrer (constat 6).

**4. Les essais.** Les quatre que nomme ECARTS existent, et échoueraient sans le
correctif :

| Essai | Pourquoi il rougirait |
|---|---|
| `the_identity_view_gives_the_counter_a_revocation_is_checked_with` (`heliosd`) | exige que le compteur annoncé diffère de celui des décisions, que le numéro tiré des décisions soit refusé et l’autre accepté, par le vrai service |
| `a_gateway_revocation_with_replacement_lands_in_order` (`astra`) | la campagne figée sur l’autre compteur ne couvrirait plus la révocation signée (`campaign.rs:400-406`) |
| `the_sweep_relays_a_gateway_revocation_until_it_is_accepted` (`astra`) | sans relais, le compteur resterait à 0 ; il vérifie aussi que l’envoi cesse |
| `a_refused_probe_returns_to_sign_and_keeps_the_replacement` (`astra-operator`) | sans la marque, le remplaçant pourrait être jeté |

Les cinq essais d’Astra dits en échec par VTR-40 avec l’autre compteur n’ont pas
été rejoués.

**Non couvert par un essai :**

- Astra redémarrée : l’essai du balayage pose la révocation dans un registre en
  mémoire (`daemon.rs:1409-1420`), jamais relu depuis son fichier ;
- une gateway réellement coupée puis revenue : l’essai simule un refus
  « indisponible », pas une connexion perdue ;
- une gateway qui annonce un compteur trop haut ou trop bas ;
- une révocation reçue après la promotion de l’identité suivante ;
- le même numéro repris après une rotation `CA-PQ` ;
- le vrai outil contre la vraie porte d’Astra (dit par ECARTS), et une vraie
  gateway (dit aussi).

**5. Les textes.** ROTATION §10.2 dit ce que fait le code, limites comprises,
sauf ce que relèvent les constats 1, 2 et 5. SRS-PKI-066 est juste pour une
gateway honnête. SRS-PKI-067 est trop absolue (constat 4).

## Constats

**1. Moyenne. Astra croit sur parole le compteur annoncé, et le contrat dit le
contraire.** `crates/astra/src/door/resolve.rs:184-198`,
`crates/astra/src/registry/transitions.rs:135-145`. ROTATION §4.2 (lignes
1294-1295) écrit qu’« Astra et la gateway […] refusent toujours le saut ». Astra
ne compare pas : elle tire le numéro précédent de l’objet lui-même, et la
campagne tient le sien de la gateway. Une gateway compromise peut donc :

- *annoncer trop haut*. Elle dit 41 au lieu de 0. L’opérateur signe la n° 42,
  Astra la garde, les postes l’acceptent (ils admettent un saut). La vraie
  gateway, une fois l’hôte assaini, la refuse comme un saut : elle n’est jamais
  révoquée, ne prend jamais le remplaçant, et Astra n’ouvre plus rien avant
  l’expiration des feuilles ou une rotation `CA-PQ`. Le numéro s’affiche avant la
  signature, mais rien ne dit à l’opérateur lequel attendre ;
- *annoncer trop bas*. Après une première révocation appliquée, elle dit 0 :
  Astra répond que la n° 1 « est déjà déposée » et refuse d’ouvrir. Si cette
  première a expiré ou date d’une ancienne ancre, Astra ouvre et fait signer une
  nouvelle n° 1, que les postes déjà à 1 refusent
  (`crates/orion-core/src/certificates.rs:577-596`) ;
- *se dire à jour*. Astra cesse de relayer, et répond « appliquée » à
  l’opérateur (`gateway.rs:140-150`) ;
- *ne rien annoncer, ou la valeur maximale* : aucune révocation n’est possible.

Portée : ADR-008 admet déjà que `root` sur la gateway peut modifier Astra, qui
tourne sur le même hôte, et qu’une gateway compromise peut retenir un objet. Le
défaut compte donc surtout quand seul le processus `heliosd` est compromis. Rien
de cela n’est écrit au §10.2.
Proposition : qu’Astra garde le plus haut numéro de révocation de gateway qu’elle
a accepté, au-delà de l’expiration et du changement d’ancre, et refuse d’ouvrir,
en le disant, si la gateway annonce autre chose. Cas à prévoir : une Astra ou une
gateway restaurée. Au minimum, corriger §4.2 et écrire la limite au §10.2.

**2. Moyenne, cas rare. Une révocation relayée tard peut ne révoquer personne, et
Astra la dit appliquée.** `crates/heliosd/src/certificates/service.rs:419-425`,
`crates/aether/src/certificates/state/gateway_identity.rs:641-647`,
`crates/astra/src/daemon.rs:544-548`. Scénario : une transition ordinaire de
l’identité 1 vers l’identité 2 est publiée ; l’opérateur dépose une révocation de
l’identité 1 ; la gateway tombe avant de la recevoir et revient après la fin du
recouvrement. Au démarrage elle promeut d’abord l’identité 2 (`crates/heliosd/src/daemon.rs:388-399`),
puis reçoit la révocation : elle ne détient plus ces feuilles, consomme le numéro
et reste en service. Le journal d’Astra annonce l’application. Une seconde
révocation peut s’ouvrir, au numéro suivant, mais rien ne dit à l’opérateur
qu’elle est nécessaire, hors un avertissement de `heliosd`. Contraire à
SRS-PKI-067 (« est révoquée ensuite, sans geste ») ; non écrit au §10.2.

**3. Faible, déjà écrite au contrat. La règle « une seule révocation par numéro »
ne survit pas à une rotation `CA-PQ`.** `transitions.rs:36-39`. Une révocation
n° 1 jamais appliquée ne compte plus une fois l’ancre changée ; une autre n° 1
est acceptée, et un poste qui tenait la première refuse le lot. ROTATION §10.2
le dit et le justifie. La réponse 35 du responsable ne prévoit pas l’exception, et
`FORMAL-MAPPING.md` §8 ne la signale pas : à lui dire. La même perte arrive si
Astra est restaurée d’une sauvegarde antérieure au dépôt ; cela n’est pas écrit.

**4. Faible. SRS-PKI-067 ne porte pas ses bornes.** `docs/engineering/SRS.md:394`.
Elle dit « jusqu’à ce qu’elle l’applique », sans l’arrêt à l’expiration des
feuilles ou au changement d’ancre, que ROTATION écrit.

**5. Faible. Registre écrit avant la règle.**

- `crates/astra/src/door/mod.rs:450-454` : une révocation déposée avant le
  correctif porte un numéro que la gateway n’acceptera jamais ; la console répond
  pourtant qu’elle est renvoyée « jusqu’à ce qu’elle l’accepte », sans dire que le
  domaine est à reconstruire. Une erreur entre au journal chaque minute.
- `crates/astra/src/distribution.rs:532-541` : deux révocations d’effets
  différents au même numéro sont encore servies ensemble, et un poste neuf refuse
  le lot. La réponse 35 donne désormais le choix : servir la première seule. Un
  tel domaine étant de toute façon à reconstruire, l’enjeu est qu’un poste neuf
  apprenne la révocation.

**6. Faible. Texte de la gateway dans le journal d’Astra.**
`crates/astra/src/daemon.rs:519-524`, `crates/astra-channel/src/gateway_client.rs:103-107`.
Une vue illisible est journalisée avec l’erreur du décodeur, qui peut citer un
fragment de la réponse. Le pair est authentifié et le balayage faisait déjà de
même pour la liste des pairs ; le lot ajoute un appel. Que des caractères de
contrôle passent réellement n’a pas été vérifié. À rapprocher d’ECA-79.

## B. Les trois commits

**`5e6cb7da`, tenu.** Déplacement sans changement d’effet : `declared` est
maintenant lu même sans registre, et l’ordre des deux réglages du service est
inversé, sans conséquence (`crates/heliosd/src/certificates/service.rs:130-139`).
À la tête :

- la coupure passe toujours par `certificate_service`, appelée par le démon
  (`crates/heliosd/src/daemon.rs:432`) et par les essais (`interop.rs:439`). Sans
  le branchement, les deux essais de coupure échoueraient ;
- `leave_out_withdrawn_at_start` n’existe plus. La fusion `8dd7675e` l’a
  remplacée par `leave_out_refused_peers`, appelée par le démon (`daemon.rs:331`)
  et par les essais (`key_negotiation/tests/mod.rs:265`). Rien n’est perdu ;
- nuance sur l’intitulé : perdre le *contenu* d’une fonction fait échouer un
  essai ; perdre son *appel* dans `run` n’est vu que pour le démarrage, par
  `a_start_leaves_out_only_the_marked_peers_the_registry_still_contradicts`, qui
  lance le vrai `run`. Aucun essai trouvé ne le voit pour la coupure (faible).

**`f5bd6071`, tenu.** La condition posée est exactement celle du module qui lit
ces champs (`crates/orion-core/src/backend/tests.rs:2356`). Les autres essais
passaient une pose vide : ils exercent la même négociation qu’avant. Les essais
du vrai pilote reçoivent toujours la pose. Aucun `allow`.

**`d2e54328`, tenu.** Un seul conflit, dans `backend/tests.rs` : deux essais
ajoutés au même endroit, tous deux gardés entiers, chacun avec sa condition, et
présents à la tête. Contrôle en plus : les lignes ajoutées et retirées par la
branche D-197 depuis la base (`17b8f631`) sont exactement celles que la fusion
apporte à `main` `46f21d6f`, sur les mêmes neuf fichiers.

## Non vérifié

- Rien n’a été compilé ni exécuté, ici comme sous Windows ou macOS.
- Les écrans d’Orion de `cf247051` et leurs essais : lus en partie.
- Le parcours entier avec un vrai outil, une vraie Astra et une vraie gateway.
- Le constat 2 n’a pas d’essai ; le sort des postes dans ce cas n’a pas été suivi.
- La cadence réelle du balayage (une minute, 20 secondes au plus par
  appel) : déduite du code, non mesurée.
- Pour `d2e54328`, la justesse de ce qui s’est fusionné sans conflit.
