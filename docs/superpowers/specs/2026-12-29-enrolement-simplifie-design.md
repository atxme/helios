# Enrôlement simplifié

**Statut** : validé le 29 décembre 2026. Les lots 0 et 1 sont implémentés
([ADR-010](../../adr/ADR-010-GUICHET-D-ENROLEMENT.md)). Le lot 2 est proposé par
[ADR-011](../../adr/ADR-011-CODE-D-APPAREIL.md) et exige une relecture
cryptographique.

## 1. Problème

L'enrôlement v5 ([V5 §15](../../specification/NEGOCIATION-DE-CLE-V5.md#15-enrôlement))
demande à une personne de transporter des fichiers. Sans tunnel, l'admission
passe en plus par la console de la gateway. Un enrôlement réel du 29 décembre
2026 a demandé trois touchers, deux onglets d'Orion, plusieurs allers-retours
`scp` et deux commandes `sudo`.

Défauts constatés ce jour-là :

| Défaut | Effet |
| --- | --- |
| `admission.txt` omet les deux empreintes exigées par `heliosd peer add` | la commande est refusée |
| la construction du document masque toute erreur en « export insuffisant », sans la journaliser | cause introuvable |
| « la proposition ne correspond pas » couvre des causes différentes | un coffre périmé n'est pas reconnaissable |
| la cérémonie d'acceptation d'une demande s'intitule « Accepter une invitation » | mauvais fichier choisi |
| `heliosd` n'est pas dans le `PATH` de `sudo` | commande introuvable |
| sans `astra-domain.json`, le coffre récupéré ne suffit pas à inviter | relais reconstruit à la main |

## 2. Objectif

L'utilisateur ne voit ni fichier, ni certificat, ni empreinte, ni commande.

| Cas | Gestes |
| --- | --- |
| ce PC, qui détient le coffre | « Ajouter ce PC », PIN, un toucher |
| un autre appareil | « Ajouter un appareil » et un toucher ; l'adresse de la gateway et un code saisis sur l'appareil ; « Autoriser » et un toucher |

Le second toucher du second cas est inévitable : les feuilles du client sont
signées sous `CA-PQ` à partir de clés qui n'existent qu'après la saisie du code.
S'en passer demanderait de confier cette émission à l'émetteur délégué d'Astra,
ce qui élargirait ses pouvoirs. Cette conception ne le propose pas.

### Ce qui ne change pas

* Les clés privées du client naissent sur le client.
* L'émission reste autorisée par une clé matérielle, sous `CA-PQ`.
* L'invitation est consommée avant l'émission.
* Le document `.orion` garde son format signé et ses vérifications à l'import.
* Aucune primitive nouvelle : HKDF, HMAC-SHA-256 et ML-DSA-87 existants (ADR-009).
* Le point de négociation garde son mTLS obligatoire.

## 3. Le guichet d'enrôlement

La gateway ouvre un service QUIC séparé, sur son propre port UDP, avec son
propre ALPN (`helios-enrolment/1`). Un appareil non admis n'a pas de certificat
client : le point de négociation ne peut pas l'accueillir sans affaiblir son
mTLS, et il n'est donc pas réutilisé.

Le guichet n'existe que sur une gateway qui a un domaine de confiance. Il ne
détient aucune clé capable d'autoriser. Il vérifie des signatures `CA-PQ` et
transporte des objets publics.

### 3.1 Admission signée (lot 1)

Nouvel objet, signé par `CA-PQ` sous le domaine de séparation
`helios-key-negotiation-admission-v5` :

```text
trust_domain_id, ca_epoch, gateway_wg_public_key,
invitation_id, request_id, nom du pair, clé WireGuard du client,
feuille TLS, feuille PQ, plancher ml_kem, allow_readmission,
not_before, not_after (15 minutes au plus)
```

La gateway vérifie la signature, le domaine, l'époque, la gateway nommée, la
fenêtre et les deux feuilles, calcule elle-même les empreintes, puis admet par
le chemin partagé `helios-provisioning`. Elle répond par l'export
d'enrôlement, nécessaire au document.

La gateway signe cette réponse avec sa clé ML-DSA-87 et Orion la vérifie avant
de la lire : le guichet n'est pas un canal authentifié
([ADR-010](../../adr/ADR-010-GUICHET-D-ENROLEMENT.md) §3).

Règles :

* `request_id` est enregistré durablement avant l'admission, au moins jusqu'à
  `not_after`. Un rejeu après `peer remove` est refusé.
* La réadmission d'une clé retirée exige `allow_readmission`, contrôlé par la
  gateway.
* L'admission signée **n'accorde jamais `admin`**.
* Une réponse perdue se redemande avec le même objet : elle rend le même
  export et ne change rien.

Pour « Ajouter ce PC », Orion produit l'invitation et la demande en interne,
consomme, émet, envoie l'admission signée et signe le document avec **la même
ouverture du coffre**, comme l'acceptation actuelle le fait à travers le tunnel.
L'identité de la gateway (feuille PQ, déjà publique) se lit au guichet et se
vérifie sous la `CA-PQ` du coffre avant le toucher.

### 3.2 Code d'appareil (lot 2)

Orion tire un secret `S` de 80 bits, affiché en quatre groupes de quatre
caractères. En sont dérivés par HKDF, avec des étiquettes distinctes :
`invitation_id`, une clé de MAC `K` et un jeton de dépôt `T`.

```mermaid
sequenceDiagram
    participant O as Orion opérateur
    participant G as Guichet
    participant C as Nouvel appareil
    O->>G: invitation signée CA-PQ, HMAC(K), SHA-256(T)
    Note over C: saisit l'adresse et le code
    C->>G: lit l'invitation (invitation_id)
    Note over C: vérifie HMAC(K) : la CA-PQ est la bonne
    C->>G: demande (trois preuves de possession), HMAC(K), T
    O->>G: lit les demandes
    Note over O: vérifie HMAC(K), consomme, émet
    O->>G: admission signée, puis document .orion
    C->>G: lit le document
```

| Acteur | Connaît `S` | Peut |
| --- | --- | --- |
| guichet, observateur du réseau | non | retarder, supprimer ; rien forger |
| détenteur du code | oui | déposer une demande pendant la fenêtre |

* L'invitation expire en 15 minutes et sert une fois.
* La gateway n'accepte une demande qu'avec `T`. Elle en garde quatre au plus par
  invitation.
* Le second toucher affiche le nom demandé. C'est la dernière barrière contre un
  code lu par-dessus l'épaule.
* Le code remplace la comparaison manuelle de l'empreinte `CA-PQ`.
* 80 bits : la recherche de `S` à partir d'`invitation_id` doit rester hors de
  portée pendant la fenêtre. **Cette longueur est à faire relire**, comme le
  dérivé choisi. Aucun PAKE n'est introduit.

Les chemins par fichiers restent pour les gateways injoignables.

## 4. Sécurité : ce qui est élargi

À reprendre explicitement dans l'ADR.

| Changement | Aujourd'hui | Proposé |
| --- | --- | --- |
| qui peut admettre un pair | un administrateur par le tunnel, ou `root` à la console | aussi le détenteur d'une clé du coffre, depuis Internet, sans `admin` |
| surface publique avant tunnel | négociation, mTLS obligatoire | plus un guichet sans authentification de transport |
| état écrit sur demande d'un inconnu | aucun | aucun sans signature `CA-PQ` ; au lot 2, quatre demandes au plus par invitation ouverte par l'opérateur |

Bornes du guichet : taille maximale par message, débit par source comme la
négociation, une seule réponse de refus, sans état d'admission ni détail de
politique, journal sans le texte du pair.

Le guichet **reste ouvert** tant que le domaine existe : une admission signée
doit pouvoir arriver sans geste en console. Un coût résiduel existe donc (une
vérification ML-DSA-87 par objet bien formé). Un réglage permet de le couper.
Le nouveau port demande aussi une redirection sur la box.

## 5. Interface Orion

Un bouton « Ajouter un appareil » dans *Profils*. Un seul écran avec trois
états : saisie, attente, terminé. Composants MUI existants, sans notes ni
sous-titres. « Ce PC » est proposé quand le coffre est présent.

Le parcours reprend à l'état en cours après fermeture. Chaque refus nomme une
action. *Astra › Enrôlement* reste pour le parcours par fichiers.

## 6. Impact sur la vérification formelle

Base : catalogue de 51 obligations et campagne `formal/` (branche
`docs/verification-formelle-v5`, `063eebc3`). Aucune propriété n'est établie, et
aucune propriété écrite dans `formal/properties/` ne cite `ENR-*`. **Aucune preuve
n'est donc invalidée.** Il faut en revanche amender le catalogue avant que la
campagne n'écrive les propriétés d'enrôlement, sinon elle modélisera un
protocole remplacé.

| Obligation | Lot 1 | Lot 2 |
| --- | --- | --- |
| ENR-01 (ancre confirmée hors bande) | inchangée : l'ancre vient du coffre local | **réécrite** : l'ancre vient du code |
| ENR-02 (invitation) | inchangée | étendue : MAC et jeton |
| ENR-03 (trois possessions) | inchangée | inchangée, plus le MAC de la demande |
| ENR-04 (consommation durable) | **étendue** à l'usage unique côté gateway | inchangée ensuite |
| ENR-05 (réadmission, plancher) | **étendue** : la gateway contrôle aussi la réadmission | inchangée ensuite |
| ENR-06 (import) | inchangée | inchangée |
| ENR-07 (aucune clé privée ne voyage) | inchangée | étendue : `S` ne voyage jamais |
| ENR-08 (amorçage gateway) | inchangée | inchangée |

À ajouter :

* **ENR-09** : une gateway n'admet par signature que sous la `CA-PQ` de son
  domaine, pour elle-même, dans la fenêtre, une seule fois, et jamais `admin`.
* **ENR-10** : sans signature ou sans jeton, le guichet ne change aucun état et
  ne révèle aucune admission.
* **MEN** : rejeu d'une admission après retrait ; inondation du guichet ;
  dépôt concurrent par un tiers ; code observé ou réutilisé ; substitution de
  l'invitation par la gateway.
* **HYP** : `S` est uniforme et reste inconnu de tout autre que l'opérateur et
  l'appareil. Cette hypothèse remplace HYP-10 sur le seul chemin du code.
* **États** : le guichet devient un nouvel écrivain de la table des pairs
  (ETAT-07) et porte un registre durable des `request_id`.

Dans Tamarin, `S` est un secret parfait. La borne liée à ses 80 bits est un
argument calculatoire **à part**, que le modèle symbolique ne fournit pas.

Documents à amender : V5 §14, §15 et §20 ; SRS (SRS-ADM, nouvelles exigences) ;
SEC (scénarios) ; FORMAL-MAPPING ; la gouvernance de la campagne
(`formal/governance/DECISIONS.md`), qui lit un catalogue daté.

## 7. Impact sur le fuzzing

| Cible | Changement | Propriété |
| --- | --- | --- |
| `enrolment_door` (nouvelle, à état, sur le modèle d'`astra_public`) | séquences de messages du guichet | jamais de panique ; aucun état modifié sans signature `CA-PQ` ou jeton ; refus uniforme ; bornes tenues |
| `enrolment_admission` (nouvelle) | objet signé intact ou muté, horloge, registre | seule l'admission authentique, dans la fenêtre et non rejouée, est acceptée ; jamais `admin` |
| `enrollment_files` (étendue) | code saisi, objets à MAC | décodage canonique du code ; MAC muté refusé ; aller-retour stable |
| `gateway_config` (étendue) | port du guichet dans le pare-feu | le port ne s'ouvre qu'avec un domaine et le réglage ; les invariants hors `Up` tiennent |
| `orion_ipc` (étendue) | nouvelles commandes | bornes de trame, aller-retour canonique |

Graines sous `fuzz/seeds/`, dictionnaires mis à jour, `fuzz/README.md`
complété. La campagne planifiée répartit déjà les cibles : deux cibles de plus
allongent chaque job.

## 8. Lots

| Lot | Contenu | Décision requise |
| --- | --- | --- |
| 0 | les six défauts du §1, sans changement de protocole | non |
| 1 | admission signée, guichet réduit à l'admission, « Ajouter ce PC » | ADR |
| 2 | code d'appareil | relecture cryptographique, amendement V5 |

Le lot 0 est utile seul. Le lot 1 traite le cas vécu.

## 9. Décisions

1. Une seule clé du coffre suffit pour admettre depuis Internet, sans `admin`.
2. « Ajouter ce PC » n'accorde pas `admin` : le premier administrateur garde un
   geste en console.
3. Le guichet reste ouvert tant que le domaine existe. Un réglage le coupe.
4. Port dédié. Un partage du port de négociation par ALPN n'est pas retenu : sa
   faisabilité sans affaiblir la négociation n'est pas vérifiée.

## 10. Validation

Tests au niveau du comportement pour chaque règle du §3, cibles du §7, FULL.
La recette matérielle (clé réelle, Windows, gateway réelle, box) reste à jouer
sur cible : WSL2 ne la prouve pas.
