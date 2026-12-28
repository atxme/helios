# B62 : relecture du classement de D-205

Date : 2026-12-28. Relecteur de classement, distinct du classeur (la session hôte). Il a aussi
écrit la relecture dont vient la fiche (`B62-vague-46.md`) : il juge ici le classement et le choix de
correction, pas la réalité de ses propres constats.
Fiche relue : D-205, `formal/governance/corrections/fixes.yaml`, non commitée. Code lu dans
`~/helios-worktrees/formal` à `9bf5a063` (contient `main` `5e1f968b`). Critères : `METHODE.md`,
`DEC-22` (1), `DEC-25`.

Exécuté : `git show`, `git log`, `grep`, et `check_corrections.py` (une erreur : D-205 n'a pas encore de
`classification_review`). Rien compilé, aucun essai : tout est par lecture.

| Point | Verdict | Disposition | Gravité | `weakens_guarantee` |
| --- | --- | --- | --- | --- |
| (1) signal et limite au §10.2 | confirmé, à préciser | `code+contrat` | moyenne | non |
| (1) phrase du §4.2 | **à séparer** | **`escalade`** | moyenne | **oui** |
| (2) | confirmé, correction à préciser | `code+contrat` | moyenne (rare) | non |
| (3), (4) | confirmés | `contrat` | faible | non |
| (5) | à corriger : pas seulement un texte | `code+contrat` | faible | non |
| (6) | confirmé | `code` | faible | non |

Nature `écart` : juste. Pour la fiche entière, `code+contrat` et gravité moyenne sont justes, une fois la
phrase du §4.2 retirée.

## (1) Refuser ou signaler

**Ne pas ajouter de refus est le choix le plus sûr.** La raison donnée (Astra restaurée) est
bonne, mais une autre pèse plus : un refus fondé sur le nombre annoncé donnerait un veto à la
gateway qu'on veut révoquer. Il lui suffirait d'annoncer un nombre incohérent. On note K le plus haut
numéro de révocation qu'Astra garde sous l'ancre actuelle, feuilles non expirées, et A le nombre annoncé.

- **A plus bas que K, même ancre : Astra refuse déjà** (`crates/astra/src/door/resolve.rs:187-195`).
  C'est exactement le refus donné en exemple. Il a aussi le défaut : une gateway qui ment vers le
  bas bloque l'ouverture. Mais ouvrir au numéro A + 1 ne servirait à rien, car les postes qui
  tiennent K le refuseraient. **Ce refus est à garder** : la phrase « ne refuse pas » de la fiche
  ne doit pas être lue comme son retrait.
- **A plus haut que K, ou rien de gardé : ne pas refuser.** Les postes acceptent un saut
  (`crates/orion-core/src/certificates.rs:590`), donc la révocation signée coupe bien la gateway qui
  ment. Un refus la laisserait en service. Le cas est aussi honnête quand la révocation précédente a
  expiré ou qu'Astra a été restaurée.
- **A plus bas qu'un numéro gardé sous une ancienne ancre : ne pas refuser.** C'est le cas
  honnête du §10.2 (révocation jamais appliquée avant une rotation `CA-PQ`). Astra garde encore
  l'objet tant que ses feuilles n'ont pas expiré : elle peut donc le signaler sans rien mémoriser de plus.

Options écartées :

- *Garder pour toujours le plus haut numéro et refuser sur lui.* Le veto demeure. C'est aussi un
  changement de format : `AstraState` refuse les champs inconnus (`crates/astra/src/registry.rs:187`), donc
  une Astra antérieure ne relirait plus le registre. Il faudrait l'accord du responsable (`DEC-25`).
- *Numéroter d'après Astra (K + 1) au lieu du nombre annoncé.* Sans veto, mais faux après une
  restauration d'Astra : les postes, déjà plus haut, refuseraient la révocation. Sous l'ancre actuelle,
  ouvrir K + 1 pendant que K attend lèverait le blocage du premier cas. Cela change la règle « rien
  d'autre ne s'ouvre » du §10.2 : au responsable, s'il le souhaite. Non demandé ici.

Précisions à la correction :

- Le signal doit se voir **avant la signature**. Le journal seul ne suffit pas : l'opérateur ne le lit
  pas à ce moment. La console d'Astra affiche déjà le numéro (`crates/astra/src/commands/revocation.rs:106`) :
  y dire qu'il ne suit pas ce qu'Astra garde. Par le tunnel, `OperatorOpened` refuse les champs inconnus :
  y ajouter un champ changerait le format. Le journal et le guide de l'opérateur suffisent là.
- Le message du refus existant (`crates/astra/src/door/mod.rs:450-454`) doit nommer les trois causes :
  non reçue, gateway restaurée, ou gateway qui ment.
- Le §10.2 doit dire ce que peut une gateway qui ment, y compris n'annoncer rien ou la valeur maximale
  (aucune révocation possible), et le remède : reconstruire le domaine.

**La phrase du §4.2 est une borne relâchée.** « Astra et la gateway […] refusent toujours le saut »
(lignes 1294-1295) est une promesse de sécurité. Le code ne l'a jamais tenue pour la gateway : la
vérification lit le numéro précédent dans l'objet. Elle reste vraie pour un poste, qu'Astra compare à
son propre registre, et pour `heliosd`. Retirer Astra de cette phrase pour la révocation de gateway aligne
le contrat sur le code en l'affaiblissant. La « règle dure » de `METHODE.md` l'interdit sans l'accord du
responsable, même si c'est le bon choix.

## (2) à (6)

- **(2)** Correction possible sans format. Le balayage lit déjà la vue de la gateway, dont l'empreinte TLS
  vient du registre (`crates/heliosd/src/certificates/astra.rs:153`). N'écrire « appliquée » que si
  la révocation nomme cette empreinte ; sinon « numéro consommé, identité en service peut-être non
  révoquée : relire l'état et ouvrir une autre révocation ». Ne pas se fier à l'empreinte PQ : c'est
  celle que sert le processus, encore l'ancienne entre une promotion et un redémarrage. Lire la vue
  **avant** l'envoi, car un remplaçant peut changer la feuille ensuite. Corriger aussi les deux messages du
  dépôt (`crates/astra/src/service.rs:1133-1137`). Un essai est nécessaire.
- **(3)** Écrire le cas de la restauration. L'exception après une rotation `CA-PQ` est déjà au §10.2,
  mais la réponse 35 ne la prévoit pas : à signaler au responsable, sans attendre de lui une décision.
- **(4)** Les bornes sont déjà dans ROTATION : c'est une précision, pas un affaiblissement.
- **(5)** Le message relève du code. Pour les deux révocations d'effets différents, écrire le cas ne
  suffit pas : il l'est déjà. L'option la plus sûre (`DEC-22` (1)) est de ne servir que la première à un
  numéro donné sous une même ancre (`crates/astra/src/distribution.rs:532-541`). La réponse 35 l'autorise
  (« garde la première »), rien ne change de format, et un poste neuf apprend enfin la révocation. L'essai
  `a_new_client_refuses_two_revocations_of_different_effects` est alors à inverser, et
  `a_client_holding_the_first_still_reaches_its_replacement` à revoir, avec le §10.2.
- **(6)** Corriger à la source, pour toutes les réponses décodées de `gateway_client.rs`, pas pour la
  seule vue d'identité. Garder la nature et la position de l'erreur, sans le texte reçu.

## Décision du responsable

**Une seule question :** accepte-t-il que le §4.2 ne promette plus qu'Astra refuse un saut pour la
révocation de la *gateway*, dont le numéro vient de celle-ci ? Réponse recommandée : oui, avec le signal
et la limite écrits, car refuser donnerait un veto à une gateway compromise.

Le reste ne l'attend pas : ni format, ni parc coupé. Aucun invariant d'ADR-005 n'est touché, ces
compteurs relevant de ROTATION et d'ADR-008.

## Corrections demandées à la fiche

1. Retirer la phrase du §4.2 de D-205 et ouvrir une fiche `escalade`, `weakens_guarantee: true`, avec la
   question ci-dessus. À défaut, passer D-205 entière en `escalade`, ce qui retarderait le reste.
2. (1) : écrire que le refus existant (nombre annoncé plus bas, même ancre) est gardé, donner la raison
   du veto, et montrer le signal à la console en plus du journal.
3. (2) : couvrir aussi le dépôt, et comparer l'empreinte TLS.
4. (5) : ajouter le service de la première seule ; « (3) à (5) : textes » est inexact.
5. Ajouter `classification_review: corrections/reviews/B62-classement-25.md`, SRS-PKI-067 à la
   justification du point (4), et garder ROTATION §4.2 dans la seule fiche escaladée.

## Non vérifié

Rien n'a été compilé ni exécuté hors du validateur. L'effet des corrections proposées aux points (2) et
(5) est déduit de la lecture. Le comportement d'une Astra restaurée n'a pas été rejoué. Je n'ai pas
cherché d'autres phrases du contrat qui promettraient le même refus d'Astra hors de ROTATION §4.2.
