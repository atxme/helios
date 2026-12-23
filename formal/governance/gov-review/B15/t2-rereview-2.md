# B15 tâche 2, PROP-IDE : re-relecture ciblée de la ronde 2

Périmètre : `2b4a5a83` et `7230865f`, base `24b8846b`. « md:N » : lignes de `PROP-IDE.md` à `7230865f`.

## Verdict

- **Conformité : ✅** (la consigne `t2-fix2.md` est appliquée).
- **Qualité : refusée.**
- **Total ouvert : Critique 1, Important 2, Mineur 2.**

La consigne 1 reprend la correction que j'avais proposée pour N-1 (« dernière lecture du profil »). Elle était mauvaise : voir C-R2-1.

## 1. Constats de la ronde 1

| Constat | État | Preuve |
| --- | --- | --- |
| N-1 | NOT ADDRESSED (repris par C-R2-1) | md:984, 1020, 1056 : ma trace est bien rejetée, mais un cache périmé sans aucune lecture pendant la tentative satisfait encore P10, P12 et P14 |
| N-2 | ADDRESSED (reliquats : I-R2-2, m-R2-1) | `conventions.definitions`, bloc md « definitions », Y-12 ; secrets datés par `SecretDisclosed`, présent dans PT-TLSC, PT-TLSG, PT-MLDSAG, PT-CWG, PT-RELAY ; conclusions dépliées (IDE-02-P04 md:616, AUT-03-P09 md:2798, P10 md:2861) |
| N-3 | ADDRESSED | table md:3175 avec statut, Y-13 sur TAM-02 à TAM-04 |
| N-4 | ADDRESSED | transmission à PROP-ETAT md:3327, R-08 md:3250 |
| m-1 | ADDRESSED | AUT-01-P22 md:2368, `selmode(resp) = m` |
| m-2 | ADDRESSED | noms définis, X-21 passe avec le parcours corrigé |
| m-3 | ADDRESSED | liste nommée `NEVER_FIRES`, INV-Y09b |
| m-4 | ADDRESSED | R-03 md:3245 cite Y-05 |
| H-1 | ADDRESSED | `_children` dans `check_props.py`, INV-X21-first-arg et first-fn |
| H-2 | NOT ADDRESSED (repris par C-R2-1) | IDE-01-P08 md:407, P09 md:425 |
| H-3 | ADDRESSED | IDE-03-P08 md:948, `client_leaf_switch` |
| H-4 | ADDRESSED | IDE-01-P13 md:497 |
| H-5 | ADDRESSED | transmission SPEC-EVENTS md:3333 |

N-4 : PROP-ETAT ne dépend pas de PROP-IDE au registre des tâches. La clause n'arrivera que si la consigne de B16 la reprend.

## 2. Casse nouvelle

### C-R2-1 (Critique) : « dernière lecture du profil » est faux pour une implémentation fidèle

IDE-01-P08, P09, IDE-03-P10, P12, P13, P14. Réponse à la question du rédacteur : **oui**.

- Contrat : §3.3 (certificats autorisés « à l'instant », état révoqué ou illisible refusé) et §13 étape 7 (« dans l'état actif/suivant du profil ») n'imposent aucune relecture. `events.yaml`, `OrionTrustStateRead` : le texte ne dit pas quel état est lu si le profil change ; le Rust lit un instantané pris à la connexion.
- La concurrence existe : la demande de mise à jour de confiance part dans le tunnel au passage à `Up` (`ROTATION-CERTIFICATS.md`, l. 3521-3530), et le renouvellement de PSK passe aussi par le tunnel (§7.6).
- Trace : tentative ouverte, instantané favorable, mise à jour, lecture du même profil montrant la feuille retirée, réponse acceptée sur l'instantané. À l'évaluateur, P10, P12 et P14 valent « faux ».
- Dans l'autre sens, les six énoncés n'exigent aucune lecture pendant la tentative : lecture favorable d'une tentative précédente, nouvelle tentative sans lecture, réponse acceptée. P08, P09, P10, P12 et P14 valent « vrai ».

La limite md:3317 reconnaît le premier point et le laisse dans les énoncés. Critique, comme les autres énoncés faux sur une trace fidèle.

**Énoncé à retenir**, avec `pr` = `prof(s)` ou `prof(s0)` et `i` l'instant de l'événement de l'antécédent ; antécédents inchangés :

```
⇒ ∃ r,n,k,j,pt,snap. OrionNegotiationStarted(pr,r,n)@k ∧ k < i
  ∧ ¬(∃ r2,n2,k2. OrionNegotiationStarted(pr,r2,n2)@k2 ∧ k < k2 ∧ k2 < i)
  ∧ OrionTrustStateRead(pr,pt,snap)@j ∧ k < j ∧ j < i ∧ Q
```

| Fiche | Q |
| --- | --- |
| IDE-01-P08 | `tls_root(snap,gfp)` |
| IDE-01-P09 | `readable(snap) ∧ ¬revoked(gfp,snap)` |
| IDE-03-P10 | `leaf_authorised(snap,gleaf(resp))` |
| IDE-03-P12 | `pair_authorised(snap,gfp,gleaf(resp))` |
| IDE-03-P13 | `pq_target(snap,gfp,pqfp_of(tgt0))` |
| IDE-03-P14 | `¬leaf_retired(snap,gleaf(resp))` |

Essais à l'évaluateur commun :

- trace fidèle avec lecture intercalée : vrai (P14) ;
- mutant de P14, feuille retirée avant la tentative et acceptée : **faux** ;
- mutant à cache périmé, aucune lecture dans la tentative : **faux** ;
- les six formes sur les traces du registre qui les visent : 179 évaluations, toutes vraies.

Limite à écrire : un retrait lu pendant la tentative, après une lecture favorable de la même tentative, n'est pas détecté. Le contrat le permet (D-42). Pour le détecter, il faudrait un argument de connexion sur `OrionTrustStateRead`. REG-N1, R-12 et la limite md:3317 sont à reprendre.

### I-R2-1 (Important) : IDE-02-P06 devient vraie à vide sur une application partielle (point 4)

md:652. L'antécédent exclut tout `PeerAdmitted`, `NetworkConfigReloaded`, `SlotRevoked`, etc. entre les deux lectures, donc aussi ceux que le rechargement fautif émet lui-même. Essai à l'évaluateur :

| Trace (application partielle : `sn2` contient un pair de plus) | P06 |
| --- | --- |
| sans événement | faux |
| `PeerAdmitted` avant l'échec | **vrai** |
| `PeerAdmitted` après l'échec | **vrai** |

La mutation de la fiche (« applique les ajouts puis refuse ») passe donc dès que les ajouts sont tracés. La trace fidèle la plus courte (lecture, échec, lecture identique) reste vraie.

Correction proposée (non essayée) : comparer deux instantanés pris par le rechargement lui-même, à son entrée et à son échec (deux nouveaux `point` de `GatewayTrustStateRead`, transmis à SPEC-EVENTS), sous la sérialisation du rechargement et des admissions, sans liste d'exclusions.

### I-R2-2 (Important) : trois définitions s'écartent du contrat ou laissent l'essentiel à inventer (point 5)

- `tls_root` (md:190) et `pair_authorised` (md:157) : « active et suivante », sans `activation_at`. Le §3.3 n'autorise la feuille TLS suivante qu'à partir de `activation_at`. Un modèle qui suit la définition accepte trop tôt.
- `pq_target` (md:158) : « une feuille PQ qu'Orion peut viser quand la connexion a présenté f », relations « aucune ». L'appariement, qui est tout l'objet d'IDE-03-P13, n'est pas dit ; le lien avec `pair_authorised` non plus.

Correction : `tls_root` et la partie TLS de `pair_authorised` : suivante seulement après `activation_at` à l'instant de la lecture. `pq_target(sn,f,q)` implique `pair_authorised(sn,f,q)`.

`AUT-03-P10` confrontée à la trace fidèle la plus courte (pose, début, achèvement, lecture, preuve) : vraie, et elle rejette un échange commencé avant la pose. Voir m-R2-2.

### Mineurs

- **m-R2-1** : reliquats de définitions. Quinze entrées du décodeur ont le même texte générique (dont `crypto_inputs_ok`, md:104). `cert_checks_ok(cert,w)` (md:95) contrôle la CA en vigueur, la clé attendue et l'empreinte admise sans les recevoir en argument ni dire dans quel instantané les lire. `client_trusted` (md:100) donne des conditions nécessaires, pas suffisantes. `at(v)` (md:89) n'est pas défini pour une référence inconnue, qu'AUT-03-P09 quantifie. Les cinq autres tirées (`pair_authorised` voir I-R2-2, `gwg`, `kct`, `resumed`) ne demandent rien d'autre.
- **m-R2-2** : AUT-03-P10 laisse libre le pair `w` du handshake ; le lier à la gateway du profil. L'absence d'identifiant d'échange est déjà transmise.

## 3. Hors diff

Rien de nouveau.

## Contrôles et non vérifié

Sur un clone jetable de `7230865f` : `check_ide.py` 0 erreur (43 cas invalides), `check_props.py` 0 erreur (100). Non relancés : mutants du producteur, `check-all.sh`. Aucun modèle, cargo, Tamarin ou TLC. L'ordre réel des lectures dans Orion n'a pas été tracé dans le code. Le paquet de diff n'a pas été lu en entier (registre lu par extraction).
