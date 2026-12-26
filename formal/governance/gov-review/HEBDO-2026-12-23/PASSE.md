# Passe de relecture de Fable du 2026-12-23

Plage : `4e3ccae4..09297a10` sur `docs/verification-formelle-v5`. Quatre
relecteurs distincts, en lecture seule, sans le raisonnement des producteurs.
Machine : VM Debian 13, sans Rust au moment des relectures : **aucun test Rust
n’a été lancé par les relecteurs** ; tout constat de code est établi par
lecture, avec `fichier:ligne` dans les rapports.

| Rapport | Relecteur | Entrées |
| --- | --- | --- |
| [R1-B61.md](R1-B61.md) | Claude Fable 5.2 | B61 |
| [R2-D62-D60-DEC22.md](R2-D62-D60-DEC22.md) | Claude Fable 5.2 | D-62 et fusion de `main` 6.7.17 ; D-60 ; `DEC-22` et fiches D-61 à D-67 |
| [R3-B60.md](R3-B60.md) | Claude Fable 5.2 | B60a, B60b |
| [R4-B14-B46-B47-hote.md](R4-B14-B46-B47-hote.md) | Claude Sonnet | B14, B46, B47, passage à l’hôte |

## 1. Verdicts

Aucun constat critique.

| Entrée | Verdict | Réserve principale |
| --- | --- | --- |
| B61 | validé avec réserves | D-57 confirmée dans le code ; la fusion avec cet Important ouvert a laissé l’écart atteindre `main` (6.8.0) |
| D-62 et fusion de `main` 6.7.17 | validé avec réserves | correctif juste et fermé ; il vivait dans un commit de fusion sans relecteur (procédé) |
| D-60 | validé avec réserves | le contrat décrit exactement les octets signés, pour une clé canonique seulement : D-67 en est le préalable |
| `DEC-22`, D-61 à D-67 | validé avec réserves | six écarts confirmés ; deux questions au responsable (§3) |
| B60b | validé avec réserves | chemin réel jamais exécuté hors Windows ; un test qui ne peut pas échouer (D-71) ; borne « six par minute » non tenue (D-70) |
| B60a | validé avec réserves | D-45 est bien « pas un écart » ; enveloppe de 2 s coopérative (D-69) ; reçu perdu sur annulation (D-68) |
| B14 | **à corriger** | le validateur ne compare pas l’état déclaré des hypothèses au registre ; l’héritage par clause omet les dépendances `H-ETAT03` sur onze clauses d’`IFC-04` |
| B46 | validé avec réserves | attendu de `CE-01` juste d’après Noise, noyau non lu |
| B47 | validé avec réserves | fiche D-59 inexacte, rectifiée ; D-58 confirmée |
| Passage à l’hôte | validé avec réserves | épingles identiques au `Dockerfile` ; un `tla2tools.jar` refusé reste en place et sert à la relance |

## 2. Suites décidées par Fable

- **B14** : correction du validateur et de l’héritage par clause sur la branche
  dédiée, avant tout résultat « établie ». Aucun résultat n’en dépend à ce jour
  (tous les verdicts sont `ouverte`).
- **`install-host.sh`** : télécharger le jar hors de son emplacement final et
  contrôler l’empreinte d’un jar déjà présent.
- **Validateurs `EXP`** : `check_exp_0102.py` (3 erreurs), `check_exp_0304.py`
  (15) et `check_exp_05.py` (7) sont rouges dans le conteneur de référence
  (Python 3.12) et sur cette machine (Python 3.13). Cause relevée sur
  `check_exp_0102.py` : des cas invalides attendent mot pour mot un message
  d’erreur de l’interpréteur Python 3.14 de l’hôte (`cannot use 'list' as a set
  element`). `check_exp_05.py` lit aussi les sources de `~/.cargo/registry`,
  absentes tant qu’aucune compilation n’a eu lieu. À corriger : aucun cas
  invalide ne doit dépendre du texte d’une exception de l’interpréteur. Les 22
  autres validateurs sont à 0 erreur, `check_challenge.py` compris (Tamarin 1.12.0).
- **Fiches** : D-68 à D-72 ouvertes ; D-59 rectifiée. Classement proposé, à
  faire valider par un relecteur distinct avant correction (`METHODE.md`) :

  | Fiche | Classement proposé | Option la plus sûre |
  | --- | --- | --- |
  | D-57, cas 1 | `code+contrat` | époque d’admission portée par la demande de pose, pose périmée refusée |
  | D-57, cas 2 | escalade (§3) | adoption des secrets au moment où l’orchestrateur applique la configuration |
  | D-58 | `code` | silence = minimum du silence mural et du temps monotone depuis le dernier changement de handshake vu |
  | D-59 | `contrat` | texte de la fiche rectifiée |
  | D-61 | `code` (test) | test de rejeu réel entre deux connexions |
  | D-63 | `code` | registre présent mais illisible : toute négociation refusée ; registre supprimé : §3 |
  | D-64 | `code+contrat` | `rejected` après authentification ; lever la contradiction §5.3 / §13 étape 4 |
  | D-65 | `code` | refuser une durée de plus de 825 jours, après contrôle des certificats déployés |
  | D-66 | escalade (§3) | refuser la feuille auto-signée dès qu’une ancre `CA-PQ` existe |
  | D-67 | `code` | refuser toute clé qui n’est pas égale à son réencodage ; test de vecteurs d’octets |
  | D-68 | `code+contrat` | reçu gardé dans l’état partagé jusqu’à la fin de la libération |
  | D-69 | `code` | tentative dans une tâche, attente bornée puis abandon |
  | D-70 | escalade (§3) | |
  | D-71 | `code` (tests) | test d’équivalence sur magasin réel ; CI Windows |
  | D-72 | à lire | |

- **Procédé** : une fusion de `main` ne porte plus de correctif de fond. Le
  correctif du code propre à la branche dédiée se fait dans un commit `fix`
  séparé et relu (`METHODE.md`, étape 8, à amender).
- **`DECISIONS.md`** : les décisions du responsable des 2026-12-14 et
  2026-12-18 citées par les fiches (dont D-55-contrat,
  `weakens_guarantee: true`) n’y figurent pas. À inscrire après confirmation.

## 3. Questions au responsable

1. **D-57, cas 2.** Déplacer l’adoption des secrets d’exécution au moment où
   l’orchestrateur applique la configuration modifie « the existing adoption
   path » de l’`AGENTS.md` racine. Accord pour le faire ?
2. **Portée de `DEC-22` (5).** Elle ne garde l’escalade que pour le format sur le
   fil, la compatibilité et l’affaiblissement ; `METHODE.md` l’exige aussi pour
   tout invariant de l’ADR-005 ou de l’`AGENTS.md` racine. D’ici la réponse,
   Fable applique la liste complète de `METHODE.md`, lue comme « modifie ou
   relâche un invariant » : une correction qui le fait respecter n’est pas
   escaladée.
3. **D-66.** Le §3.4 du contrat refuse une feuille de gateway auto-signée sans
   exception ; `ROTATION-CERTIFICATS` l’admet jusqu’à la bascule. Laquelle des
   deux lectures tient ? L’effet porte sur les profils sans bloc de confiance.
4. **D-63, registre supprimé.** Un registre des certificats absent donne le même
   repli sur `network.toml` qu’un registre corrompu, et le §10.2 le permet.
   Faut-il refuser aussi dès qu’un registre a existé ?
5. **D-70.** « Six négociations au plus par fenêtre de 60 secondes » : corriger
   le texte pour dire la borne tenue, ou borner le code ?
6. **Slot vide au plancher `ml_kem`.** Un pair dont le slot est vide reste
   joignable sans PSK au plan de données (clé nulle, `AllowedIPs` gardés) : le
   détenteur de la seule clé privée WireGuard peut établir un handshake. Est-ce
   voulu ?
7. **Windows.** D-37, D-42, D-55 et la référence `Never` de D-56 sont livrés dans
   Orion 7.8.0 sans exécution sur Windows (DPAPI, WireGuard-NT). Essai sur poste
   avant déploiement.

8. **D-65** (ajoutée après la relecture du classement). Le contrat borne un
   certificat à 825 jours ; l’interface opérateur émet des feuilles jusqu’à
   1825 jours (enrôlement) et 3650 jours (gateway). Refuser à la réception peut
   couper un parc déployé. Borner l’émission, refuser à la vérification après
   inventaire, ou corriger la borne du contrat ?
9. **D-63 et D-74** (ajoutée pendant la correction de D-63). La correction
   relue fait d’un registre présent mais illisible une erreur de démarrage :
   c’est le seul choix qui ne donne à aucun pair un accès nouveau (démarrer
   sans négociation installerait les pairs de `network.toml` sans PSK, pair
   révoqué compris). Mais une gateway qui ne démarre pas ne pose pas son
   kill-switch (D-74, préexistant pour toute erreur de démarrage), et deux cas
   qui démarraient sur `main` ne démarrent plus : port de négociation absent,
   et feuille PQ auto-signée héritée. Fusionner D-63 telle quelle, ou attendre
   que D-74 pose le kill-switch avant toute étape qui peut échouer ? Fable
   **retient la branche sans la fusionner** jusqu’à cette réponse.
10. **D-57, publication unique** (ajoutée pendant la correction du cas 1). La
    correction relue refuse une pose de PSK réservée sous une admission
    retirée par une publication. Quand une seule publication retire et
    réadmet la même clé WireGuard (réenrôlement avec d’autres épingles), la
    gateway n’observe aucun retrait : le pair garde son PSK et son slot. Le
    §11.1 définit le retrait par la publication. Un changement d’identité
    d’un pair à clé WireGuard inchangée doit-il valoir retrait puis
    réadmission ? À trancher avec le cas 2 (question 1).

**Réponses reçues le 2026-12-23** (`DEC-23`) : questions 9 (D-74 d’abord,
puis D-63), 1 (oui), 10 (oui) et 8 (825 jours si le contrat le demande). Les
questions 2 à 7 restent ouvertes. Questions nouvelles, nées des corrections :

11. **D-65, refus à la vérification.** Les 1825 et 3650 jours de l’interface
    portaient bien sur des feuilles PQ, que le §3.4 borne à 825 jours pour les
    deux rôles. L’émission est maintenant bornée. Refuser à la vérification
    couperait toute feuille déjà émise au-delà (y compris les anciennes
    saisies « 825 », qui dépassent de 300 s). Le parc contient-il de telles
    feuilles, et accepte-t-on de les réémettre à la main ?
12. **Identité d’admission, champs non tranchés.** Le changement des épingles
    TLS ou PQ vaut retrait puis réadmission. L’adresse du pair, le droit
    `admin`, un PSK statique modifié à la main et un plancher de mode relevé
    ne le valent pas aujourd’hui : le contrat ne le dit pas. Lesquels doivent
    le valoir ?
13. **D-78.** Avec un registre de certificats, changer les épingles coupe le
    pair mais ne retire pas son ancien certificat. Faut-il révoquer la fiche,
    ou refuser le changement d’épingles quand une fiche existe ?
14. **D-81, gravité élevée.** Deux publications concurrentes de l’API
    peuvent annuler une révocation : la seconde, préparée sur une copie
    périmée, réécrit `network.toml` avec le pair retiré, et le veilleur le
    réadmet. Depuis la suite de D-57 le pair revient sans ses PSK, mais
    admis. La correction touche l’architecture : (i) l’orchestrateur réécrit
    le fichier après réconciliation, (ii) l’orchestrateur devient le seul
    écrivain du fichier, ou (iii) les publications de l’API sont sérialisées
    de la lecture à l’application. Fable recommande (iii) d’abord, plus petit
    et sans changement de propriété du fichier, puis (ii) si le fichier édité
    à la main doit être couvert. Laquelle ?
    Complément du 2026-12-24 (D-96) : la CLI écrit aussi `network.toml`
    depuis un autre processus, sans verrou partagé avec le démon ; un retrait
    fait par elle pendant qu’un commit relève un plancher peut être écrasé et
    le pair réadmis (fenêtre d’une écriture). L’option (ii), ou un verrou de
    fichier entre processus, le couvrirait ; (iii) seule ne le couvre pas.
    Suite du 2026-12-24 : D-96 est reclassée `code` (verrou de fichier
    entre processus, sans changer qui écrit) et ne dépend plus de la réponse.
    Reste pour la question : l’API écrit sa copie en mémoire et peut écraser
    un retrait de la CLI que le démon n’a pas encore relu.

15. **D-93 (1), PSK statique d’un pair auquel on ajoute des épingles.**
    Ajouter des épingles à un pair qui n’en avait pas (parc ancien en
    `static_psk`) vaut changement d’identité : son PSK statique est écarté à
    chaud, mais la table scellée le garde et il revient au redémarrage. Trois
    lectures : (i) garder ce comportement et le dire au §11.1 ; (ii) conserver
    aussi le PSK à chaud (amende le §11.1, qui veut retrait puis
    réadmission) ; (iii) purger avec annonce, perte sans retour d’un PSK
    configuré par l’opérateur. Fable recommande (iii) seulement si le parc
    ancien n’existe plus, sinon (i). Laquelle ?
16. **D-93 (3), table scellée des PSK statiques.** La table est indexée par
    clé publique WireGuard et ne porte ni admission ni épingle : un retrait,
    ou un retrait puis une réadmission, faits démon arrêté ou dans un même
    cycle de relecture du fichier, laissent l’ancien PSK, qu’un pair réadmis
    retrouve. Le fermer demande d’ajouter l’admission ou l’épingle à chaque
    entrée, donc un changement de format sur disque avec migration. Le
    responsable le veut-il ? (Une purge au démarrage a été écartée : un
    fichier vide ou une sauvegarde ancienne détruirait les PSK d’un parc
    sain.)

Le classement du §2 a été relu par un agent distinct :
[B62-classement.md](../../corrections/reviews/B62-classement.md). Onze fiches
sont `classe` et confiées au batch B62 ; D-65, D-66 et D-70 sont `escalade`.

17. **D-123, rejeu d’une révocation identique côté gateway (ECA-38).**
    ROTATION §4.2 veut ce rejeu sans effet. Orion peut s’y aligner sans rien
    changer à ce qu’il garde (lot de D-115). La gateway, elle, ne garde rien
    qui identifie la révocation déjà appliquée : après une réponse perdue, le
    rejeu demandé par Astra est refusé à chaque essai et l’approbation n’est
    jamais consommée. Le fermer demande d’écrire dans le registre existant
    une entrée par feuille révoquée, avec l’empreinte de l’objet signé :
    aucun champ nouveau, mais un contenu persistant nouveau, qui entre dans
    l’empreinte d’état et consomme la capacité des entrées. Le responsable
    le veut-il, ou préfère-t-il écrire l’exception dans ROTATION, ce qui
    laisse l’effet ?
    Troisième voie, relevée par le relecteur, sans rien écrire sur disque :
    garder en mémoire dans le démon l’empreinte de la dernière révocation
    appliquée par identité ; elle couvre le rejeu après une réponse perdue
    tant que le démon vit, pas après son redémarrage.
18. **D-126, corps de `POST /api/network` préparé avant un retrait.** La
    correction de D-81 refuse une requête dépassée par un changement survenu
    après son arrivée ; un corps préparé par le client avant un retrait
    réadmet encore le pair (limite écrite au §11.2). Le fermer demande que
    `GET /api/network` rende un jeton de version et que `POST` l’exige, donc
    un changement de l’API. Le responsable le veut-il, ou la limite reste-t-elle ?

19. **D-130, révocation dont l’époque saute.** Un poste qui n’a jamais vu
    l’époque 1 refuse la seule époque 2 et rejette tout le lot de mises à
    jour. Peut-on appliquer une révocation signée dont l’époque dépasse
    `current + 1`, au prix de ne jamais apprendre les empreintes
    intermédiaires ?

20. **D-138, deux révocations de la même feuille.** Si une seconde révocation
    renomme les mêmes feuilles et qu’Astra ressert encore la première, Orion
    ne reconnaît plus celle-ci et rejette tout le lot jusqu’à l’expiration
    des feuilles. Peut-on tenir pour sans effet une révocation d’époque
    inférieure, vérifiée sous l’ancre courante, dont toutes les feuilles sont
    déjà révoquées au registre local ou expirées (changement du §4.2 de
    ROTATION) ? La purge n’est pas couverte par cette piste.

21. **D-139, rotation de gateway après un abandon.** Après l’abandon d’une
    transition de gateway, aucun poste ne peut suivre la rotation suivante
    (par lecture, non reproduit). Orion doit-il accepter un tombstone signé
    `CA-PQ` sans détenir la transition annulée et avancer sa seule décision
    (amendement du §6.3 de ROTATION), ou faut-il interdire l’abandon tant que
    ce chemin n’existe pas ?

22. **D-136, garde d’une transition abandonnée.** Aujourd’hui Astra efface
    l’enregistrement d’abandon au bout de 2 s : la transition annulée, encore
    stockée, redevient publiable (reproduit). La correction écrite
    (`fix/formal-D-136`, non fusionnée) garde l’abandon jusqu’au `not_after`
    de la transition ; mais le refus de publier porte sur l’ÉPOQUE : si la
    gateway n’avait jamais installé la transition abandonnée, sa remplaçante
    porte la même époque et reste impubliable jusqu’à ce `not_after`
    (reproduit par le relecteur), sans commande pour lever la garde. Deux
    options : (a) refuser seulement l’empreinte abandonnée, ce qui admet une
    remplaçante à la même époque, contre la lecture « l’abandon est la
    décision de cette époque » du §6.3 ; (b) garder le refus par époque et
    faire consommer l’époque (la remplaçante prend l’époque suivante), ce qui
    touche la gateway et l’opérateur. Laquelle ? À lire avec la question 21 :
    l’abandon n’est aujourd’hui jamais servi aux postes (stocké non publié,
    confirmé par lecture), alors que le §6.3 dit qu’il est distribué.

23. **D-143, rotation de la clé de service d’Astra.** ROTATION §12.1 la
    déclare obligatoire et §12.5 ne la reporte pas, mais rien ne la produit ni
    ne la distribue (par lecture). La rotation et le remplacement d’urgence
    de cette clé sont-ils à construire, avec une livraison d’urgence à
    concevoir, ou à reporter au §12.5 en écrivant qu’une clé compromise
    impose un ré-enrôlement ?

24. **D-112, plafond strict (ECA-39, SRS-PSK-058).** Conception retenue par
    la campagne, en cours d’écriture : `heliosd` pose dans la table du
    pare-feu un `drop` par adresse de tunnel du pair, avant la règle des flux
    établis ; aucun format ne change. Trois points sont au responsable.
    (a) Le plafond tenu par `heliosd` peut être dépassé du trafic de deux
    PAR-07 et ne tient pas si le démon est mort : cela suffit-il, ou faut-il
    une échéance et un quota dans le noyau (extension de `vendor/rustables`,
    table persistante) ? (b) Si nftables refuse aussi, ou si une remontée
    échoue alors que l’ancienne interface subsiste, peut-on couper tous les
    pairs ? Le lot ne le fait pas : il réessaie et alerte. (c) `psk_blocked`
    peut-il signifier aussi « trafic bloqué au plafond » ? Le lot le
    réutilise, sans champ nouveau. (d) Quand un retrait dû à 24 h ou 100 Gio
    est refusé et que les compteurs ne se lisent pas, le lot coupe le pair à
    la deuxième lecture échouée de suite, donc avant 25 h : est-ce voulu, ou
    faut-il attendre 25 h ?

25. **D-161 et D-162, Orion sous macOS : question retirée le 2026-12-25.**
    ADR-001 et `docs/ROADMAP.md` disent macOS hors périmètre d’Orion ; les
    deux fiches sont closes. Reste à savoir, sans urgence : le code propre à
    macOS d’Orion, jamais compilé, doit-il rester dans le dépôt ?

Réponses reçues le 2026-12-24 par `main` `e6029956` (`docs/engineering/`,
FORMAL-MAPPING §8 point 7 et ECARTS) : la question sur D-66 (§3.4 vaut
partout), la question 13 (D-78 : épingles contredites refusées) et la
question 14 (D-81 : modification de l’API refusée après un autre changement,
retrait jamais refusé) sont tranchées et corrigées par le responsable, comme
D-70 (`main` `2e326001` : le texte ne promet plus de cadence côté Orion). Du même
jour : ECA-37 et ECA-43 (fiche D-111), ECA-39 (fiche D-112).

Réponses reçues le 2026-12-25 par `main` `05732613`
(`docs/engineering/FORMAL-MAPPING.md`, « Réponses du responsable, 25 décembre
2026 », et ECARTS), consignées en `DEC-25` : questions 2, 4, 6, 7, 11, 12,
15 à 25. Toutes les questions de cette section ont une réponse. Sont faites
à part par le responsable, depuis `main` : les questions 4 (ECA-54), 6
(ECA-53), 17 (D-123), 18 (D-126, après D-131) et 19, 20 (D-130, D-138).
Reviennent à la campagne : 21 et 22 (D-136, D-139, sur `fix/formal-D-136`),
D-125, D-127 et D-131. Question 11 (D-65) : après l’inventaire des
certificats en service, que la campagne ne peut pas faire. Question 24 :
garder ce qui est livré, puis essai sur la gateway par le responsable.

Question nouvelle, du 2026-12-25 :

26. **D-164, validation perdue puis redémarrage d’Orion.** Si la réponse de
    la gateway se perd et qu’Orion redémarre, la génération confirmée par la
    gateway n’est jamais adoptée par le poste : Orion ne garde la validation
    envoyée qu’en mémoire et ne peut pas la signer de nouveau à l’identique.
    Sortie actuelle, après `not_after` : retirer puis réadmettre le pair. Le
    fermer demande d’écrire sur le disque d’Orion, avant l’envoi, les octets
    envoyés. Proposition : un fichier à part, qu’un Orion ancien ignore
    (un champ dans l’état de confiance casserait le retour arrière).
    Accepte-t-on ce fichier nouveau ?

Reçu le 2026-12-25 par `main` `c95cd7f2` (Helios 6.10.1 / Orion 7.10.1) :
les corrections « à part » des questions 4, 17, 18, 19 et 20 sont faites par
le responsable (D-123, D-126, D-130, D-138 fusionnées), la question 23 aussi
(texte) ; question 26 : oui, par la campagne (D-164), avec un fichier à part
à côté du coffre d’Orion, effacé à la réponse ou à l’échéance.

Question nouvelle, du 2026-12-25, née de la relecture du lot D-131, D-127,
D-125 (non fusionné) :

27. **D-125 et D-127, trois points.** (a) Quand le pare-feu échoue pendant
    une publication qui change l’identité d’un pair, le lot coupe ce pair
    comme un pair retiré, jusqu’à une réécriture de `network.toml` ou un
    redémarrage ; d’ici là l’API refuse toute modification sauf la
    révocation. C’est le plus sûr, mais une panne passagère du pare-feu coupe
    un pair sain : accepte-t-on ? (le relecteur recommande oui). (b) Un pair
    dont le certificat a été renouvelé, retiré puis rétabli avec son ancienne
    ligne, est désormais refusé ; il faut le réadmettre par `peer add` :
    lecture de Fable, c’est l’effet voulu par ECA-48. (c) La correction de
    D-127 est contournée au redémarrage : `heliosd` recharge les épingles du
    fichier, accepte l’ancien certificat et refuse le nouveau. Comparer au
    démarrage couperait tout pair déjà renouvelé, car rien ne met à jour les
    épingles de `network.toml`. Le fermer demande une marque persistée au
    registre (« fiche contredite »), donc un format : accepte-t-on cette
    marque ? D’ici là D-127 et ECA-48 ne sont pas clos.

Question facultative, du 2026-12-26 :

28. **D-174, renouvellement dont la réponse s’est perdue.** Si Orion ne
    redémarre qu’après la promotion de la génération par la gateway, le poste
    garde l’ancienne feuille, que la gateway refuse : il faut retirer puis
    réadmettre le pair (la récupération du §7.5 ne s’applique pas, elle exige
    la dernière génération enregistrée). La campagne écrit cette limite au
    §7.3. Veut-on en plus qu’Orion essaie son candidat après
    `activation_at` ? Ce serait sans format, mais contraire au §7.3 actuel ;
    le relecteur recommande de garder la limite.

Question 29, du 2026-12-26 : **RETIRÉE le même jour, sa prémisse était
fausse.** Elle affirmait que la gateway met en service à `not_after` une
transition d’identité préparée et jamais publiée. C’est faux : `heliosd`
refuse de promouvoir une transition non publiée
(`helios-provisioning/src/certificates/transitions.rs:126-132`,
`heliosd/src/gateway_rotation.rs:610-613`, essai dans
`gateway_rotation/tests.rs`). L’essai qui fondait la question ne portait que
sur l’état `aether`, sans la garde de `heliosd`. La phrase correspondante du
§6.3, écrite par la vague 28, est fausse et à corriger (D-177).

Question qui la remplace :

30. **Abandon tardif d’une rotation d’identité de gateway jamais publiée.**
    Une transition abandonnée dans Astra mais dont l’abandon n’a pas été
    appliqué sur la gateway avant `activation_at` : la gateway refuse ensuite
    l’abandon (§6.3), ne promeut pas (non publiée) et, par lecture, un
    redémarrage n’écoute plus ; elle reste bloquée. Voulez-vous que la gateway
    accepte, après `activation_at`, l’abandon d’une transition qui n’a jamais
    été publiée ? Cela modifie le §6.3. Le relecteur recommande oui : aucun
    poste ne détient cette transition.

31. **Sortie d’urgence après révocation de l’identité de la gateway (D-185).**
    Elle n’est pas prouvée de bout en bout (ROTATION §10.2). Après la
    révocation, un poste qui n’a plus de tunnel avant d’avoir reçu le
    remplaçant doit être réenrôlé. (a) L’acceptez-vous comme procédure
    d’urgence, ou (b) voulez-vous un import hors ligne (§8.4 : export signé
    par Astra, import dans Orion, aujourd’hui sans appelant) ? Et le parcours
    de révocation de l’opérateur doit-il publier lui-même le remplaçant,
    geste irréversible ? Le relecteur recommande (a), avec la publication
    dans le parcours. Sans attendre, la campagne écrit la procédure
    (révoquer, publier, laisser les postes recevoir, puis installer et
    redémarrer) et fait redemander Orion tout de suite après une révocation
    appliquée (D-184).

32. **Gateway dont l’identité est révoquée (D-189), gravité haute.** Établi
    par essai avec le vrai démarrage de `heliosd`, son écouteur et le client
    Orion : quand l’identité de la gateway est révoquée, celle-ci continue
    d’accepter les négociations sous cette identité jusqu’à son redémarrage,
    même remplaçant installé ; deux journaux disent le contraire. Doit-elle
    les refuser immédiatement ? Si oui, plus aucun poste à PSK négociée ne
    négocie jusqu’à l’installation du remplaçant ET le redémarrage ; leurs
    tunnels tombent, et ceux qui n’ont pas reçu le remplaçant par le tunnel
    doivent être réenrôlés. Le relecteur recommande de ne pas livrer le
    refus immédiat seul (il couperait la seule voie de distribution, faute
    d’import hors ligne) : garder le comportement, corriger les journaux,
    redémarrer au plus tôt avec un délai maximal écrit, et offrir à
    l’opérateur une option explicite « couper maintenant » quand la clé est
    réellement compromise. Le refus d’office redevient préférable si
    l’import hors ligne de la question 31 (b) existe.
    À savoir pour décider (par lecture, classement 20) : « couper
    maintenant » existe déjà, c’est redémarrer le service ; remplaçant
    installé, tous les tunnels tombent une fois et les postes sans
    remplaçant sont à réenrôler ; SANS remplaçant installé et avec un port
    de négociation déclaré, `heliosd` ne démarre plus du tout
    (`daemon.rs:381`), pour aucun pair, même classique.

**Réponses du responsable aux questions 27 à 32, 2026-12-26** : consignées
dans `DEC-26` (source : `docs/engineering/FORMAL-MAPPING.md` §8, `main`
`70d4574a`). 27 (a), (b), (c) : oui, format accepté pour (c). 28 : non. 30 :
oui, pour une transition jamais publiée et elle seule. 31 : (a), avec la
publication dans le parcours de révocation. 32 : non au refus d’office ;
journaux, alerte, délai maximal de redémarrage et option « couper
maintenant ». Aucune question n’est ouverte à cette date.

**Question 33 au responsable, 2026-12-26 (D-190, D-191 ; `ADR-001` règle 4).**
La correction de la fuite D-190 pose, sous Linux, des routes `unreachable`
(proto 171) avant de vider les adresses de l’adaptateur, et les retire une
fois les routes du tunnel remises. Si Orion meurt pendant une pose, ou après
une pose échouée, ces routes restent : les préfixes du profil sont refusés, et
supprimer l’interface ne rend plus l’accès ; il faut relancer le moteur,
redémarrer le poste ou vider ces routes. Avant la correction, le trafic
sortait en clair dans le même cas. La campagne a choisi de ne pas fuir plutôt
que de ne pas bloquer (`DEC-25`, option la plus sûre). Le responsable
accepte-t-il ce blocage au regard de la règle 4 d’`ADR-001` (« rien ne doit
rester bloqué »), ou veut-il autre chose (par exemple un service qui lève la
garde à la mort du moteur) ? Par lecture, non essayé : après un plantage sous
Linux l’interface du noyau restait déjà, et le poste était déjà coupé, à
l’inverse de ce qu’écrivent `ADR-001:213` et `SDD.md:817`.

**Question 34 au responsable, 2026-12-26 (D-182, D-195 ; réponse 30).** La
gateway accepte maintenant, après `activation_at`, l’abandon d’une transition
jamais publiée. Mais aucun outil ne signe ni ne dépose un abandon après cette
date : une gateway bloquée dont l’opérateur n’a pas déjà le document signé en
fichier le reste. Pour la débloquer, deux bornes seraient à relâcher :
(a) l’outil de l’opérateur ouvre un abandon tardif seulement si la gateway
répond « non publiée », avec un avertissement ; (b) Astra accepte ce dépôt
tardif pour une transition qu’il n’a jamais publiée, sinon les postes
prennent la rotation suivante pour un saut d’époque et perdent la gateway. Le
responsable accepte-t-il (a) et (b) ? (c) Faut-il aussi écrire le fichier
d’abandon dès la signature ? Cela ne relâche aucune borne, mais un abandon
appliqué à la main et jamais reçu par Astra fait perdre la gateway aux postes
à la rotation suivante ; la campagne ne le fait pas avant la réponse.

**Question 35 au responsable, 2026-12-26 (D-196).** Une révocation d’identité
de gateway reçue par Astra, non relayée à la gateway, puis refaite par
l’opérateur passé la campagne, donne deux révocations différentes au même
compteur : le poste refuse le lot entier (`GenerationConflict`, par essai),
remplaçant compris, tant qu’Astra sert les deux (par lecture). Correction la
plus sûre selon le relecteur : Astra refuse une seconde révocation différente
au même compteur **et relaie lui-même la première à la gateway**. Le refus
seul rendrait la révocation impossible. Astra appliquerait alors seul une
révocation qui coupe le parc : le responsable l’accepte-t-il ?

## 4. Non exécuté

Tests Rust des lots relus ; test de reproduction de D-57 ; mutation du test de
D-62 ; validateurs `EXP` (rouges sur cette machine tant que les sources Cargo
et Tamarin n’y étaient pas) ; 17 des 23 fiches de contrat de B61 non relues
ligne à ligne ; chemins `cfg(windows)`.
