# B15 tâche 2, PROP-IDE : ronde de correction 1

FIX_BASE : 7581be56. Relecture : `t2-review.md` (à lire en entier). Traiter C-1 à C-4, I-1 à I-14 et les mineurs 1 à 8.
Les corrections proposées par le relecteur valent consigne, avec les décisions suivantes du coordinateur.

1. **`honnete(p)`** : une seule définition, celle de `prop-fra.yaml` `conventions` (ni hôte ni clé ML-DSA à l'adversaire). Pour le reste, des prédicats nommés dans la formule : clé TLS du client non divulguée, clé TLS / ML-DSA de la gateway non divulguées. Aucune garde ne reste dans la seule prose (I-2).
2. **Formes d'événements** : celles de PROP-FRA, `RequestSent` compris (I-3). R-03 est à réécrire.
3. **`conventions`, `formal.trace` et règles X-17 à X-25** : adoptés pour toute propriété sur des événements. Les propriétés de fonction (FIL, IDE-04-P01 à P09) en sont exemptées par une liste déclarée, avec la raison. La matrice -Enn × -Pnn et une trace par couple (propriété, profil) sont exigées sur le reste. Refaire passer par l'évaluateur les traces fautives de C-1, C-3, I-1 : il doit rendre « faux » sur les anciens énoncés.
4. **C-2** : énoncer sur l'état et l'horloge LUS au point de contrôle. La forme forte n'est pas revendiquée ; le dire en `limits`.
5. **C-4** : `AUT-03-P08` en sûreté (« pas de nouvelle tentative ni d'Up sans échec enregistré »), pas en vivacité.
6. **I-4** : ajouter l'accord vu d'Orion (réponse vérifiée ⇒ requête acceptée par la gateway), `gateway_nonce` compris ; rattacher mode et transaction à TAM-03/TAM-04.
7. **I-5** : le handshake lu par Orion appartient à AUT-03, sous HYP nommées. ETAT-03 reste le côté gateway ; corriger la frontière.
8. **I-6** : énoncer l'unicité sur active, suivante et en attente. L'admission exigée par `IDE-03-P01` et `IDE-04-P11` doit admettre la génération N+1.
9. **I-8** : `IDE-03-P12` suit le contrat, sans relecture forcée.
10. **I-11** : MUT-02 contredit aussi `AUT-01-P19`. Dire sous quelle portée.
11. **I-14** : aucun porteur inventé. Si aucun lot du registre des tâches ne peut porter `FIL-01-P09`, le déclarer comme manque avec un propriétaire.
12. **Doublons** : garder les identifiants. Ajouter une table `lemma_groups` (TAM-02, TAM-03, TAM-04) selon le noyau du relecteur, et renvoyer à PROP-FRA pour les recoupements.
13. **Écart (c)** : reprendre la portée exacte du relecteur.
14. **Écart (d), CONFIRMÉ par essai** : un certificat révoqué ou remplacé, encore épinglé dans `network.toml`, est admis et va jusqu'au commit ; `release` a le même repli. Cause : `protocol.rs` (`prepare`, `client_trust_holds`, `certificate_peer`, `release`). Fiche D-62 à la clôture ; correctif confié hors campagne. L'inscrire dans les écarts, rattaché aux propriétés IDE-02/IDE-03 qu'il contredit. Les énoncés suivent le contrat, les verdicts restent `ouverte`.

Fichiers permis : `formal/properties/prop-ide/`, plus `formal/properties/prop-fra/check_props.py` et la clé `conventions` de `prop-fra.yaml` (et leurs cas invalides) si l'évaluateur commun doit être étendu. Aucun énoncé FRA ne change ; prop-fra reste à 0 erreur. Pas de second évaluateur.

Contrôles : `check_ide.py`, `check_props.py`, mutations des règles touchées, `check-all.sh` (seul `check_ind01.py` peut être rouge). Pas de cargo, Tamarin ni TLC. Aucun sous-agent.
Commits par chemins explicites (plusieurs si utile). Rapport : section « Fix round 1 » ajoutée à `t2-report.md` : une ligne par constat, la matrice, les commandes et leur sortie.
