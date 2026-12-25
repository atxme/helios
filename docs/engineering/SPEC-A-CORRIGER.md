# SPEC-A-CORRIGER — Textes de spécification à traiter

Statut : non normatif, voir [README §1](README.md#1-statut). Ce fichier liste chaque
passage d'une spécification qui ne dit pas ce que le système doit faire. Le détail d'un
écart est dans [ECARTS](ECARTS.md), un seul endroit, sous le même numéro ; les défauts du
seul logiciel n'apparaissent que là-bas.

## 1. Règles

- Une ligne sort du §2 ou du §3 quand le texte est corrigé ; elle passe au §4 avec sa date.
- V5 et ROTATION servent de base à la campagne formelle, numéros de ligne compris. Leur
  correction se fait donc **avec elle**, jamais seule.
- Un texte et le code qu'il décrit changent ensemble : la colonne « Avec » le dit.

## 2. Décidé, à écrire

| Écart | Texte | Il dit | Il doit dire | Avec |
| --- | --- | --- | --- | --- |
| VIE-01 | catalogue formel, ligne VIE-01 | le renouvellement passe toujours par le tunnel | sauf si la MTU est trop étroite pour QUIC : alors par le port public, comme V5 §7.6 | la campagne |
| VIE-09, ECA-43 | V5 §11.4 et §17.1 ; catalogue formel, ligne VIE-09 | après un échec, l'adaptateur reste monté | l'échec d'une connexion demandée ou un plantage d'Orion rétablit l'accès ; un tunnel établi puis perdu reste protégé | la campagne |
| ECA-43 | TESTING, invariant 5 ; README d'Orion, « Cycle de vie » ; ARCHITECTURE, « Orion lifecycle » | seule la déconnexion démonte l'adaptateur | la règle de l'ADR-001 §3 bis amendé | le code de SDD-MEC-19 |
| ECA-04 | V5 §3.4, note de non-conformité D-65 | le logiciel accepte encore un certificat PQ de plus de 825 jours | retirer la note | le code du refus |
| ECA-47 | V5 §11.2 | `POST /api/network` est refusé si la configuration a changé pendant son traitement | il l'est aussi si elle a changé depuis la lecture de l'appelant, par un jeton de version | le code |
| ECA-49 | ROTATION §4.2 | une époque de révocation ne saute jamais | une révocation bien signée d'époque supérieure est acceptée ; sans effet si toutes ses feuilles sont déjà révoquées | le code |
| ECA-50 | ROTATION §12.1 et §12.5 | la rotation de la clé de service d'Astra est obligatoire | elle est reportée ; une clé compromise impose un réenrôlement | rien |
| ECA-53 | V5 §11.1, §12.2 et §12.5 | un slot vidé écrit une clé nulle | pour un pair `ml_kem`, il écrit une clé aléatoire que personne ne détient | le code |
| ECA-54 | ROTATION §10.2 | sans registre, les empreintes de `network.toml` servent | seulement si aucun registre n'a jamais existé ; sinon la gateway refuse de démarrer | le code |

## 3. À décider : corriger le texte ou le code

| Écart | Texte | Il dit | Le logiciel fait | Proposition |
| --- | --- | --- | --- | --- |
| ECA-09 | ADR-008 §3 | la clé d'émission d'Astra est scellée | il l'écrit en clair dans un fichier privé | corriger le code |
| ECA-16 | V5 §4.3 | réamorçage avant chaque clé privée | il ajoute une entrée, sans forcer le réamorçage | corriger le texte, avec sa justification |
| ECA-17 | V5 §4.3 | les clés TLS viennent du générateur d'AWS-LC | celles du port public viennent de `ring` | corriger le code, ou restreindre le texte |
| ECA-35 | ROTATION §10.1, champ `effective_at` | la fonction existe | seul Orion sait la retenir, pour une gateway | retirer la fonction du texte tant qu'elle n'est pas réalisée |
| ECA-21 | ROTATION §7.5 | la demande de récupération porte deux champs de version | ils n'existent pas | corriger le texte |
| ECA-22 | ROTATION §8.1.1 | empreinte calculée sur les objets complets | il hache leurs empreintes | corriger le texte |
| ECA-23 | ROTATION §8.4 | document hors ligne signé en JCS | il signe une forme binaire | corriger le texte |

Une proposition n'est pas une décision. Les contradictions entre anciens documents, sans
effet sur le logiciel, restent dans [REPRISE §4](REPRISE.md#4-contradictions-entre-anciens-documents).

## 4. Fait

| Écart | Texte | Corrigé le |
| --- | --- | --- |
| VIE-09, ECA-36, ECA-37, ECA-43 | ADR-001 §3 bis : adaptateur monté dès la demande, accès rétabli après un échec ou un plantage | 24 décembre 2026 |
| ECA-24 | V5 §11.2 : une modification par l'API est refusée si la configuration a changé ; un retrait ne l'est jamais | 24 décembre 2026 |
| ECA-26 | V5 §11.1 : des épingles que la fiche du registre contredit sont refusées | 24 décembre 2026 |
| ECA-27 | V5 §3.4, ROTATION §0.2 et §13.2 : aucune tolérance d'un certificat auto-signé dès que le profil a une ancre `CA-PQ` | 24 décembre 2026 |
| ECA-28 | V5 §4.5 et §13 : aucun nombre de négociations par minute promis par Orion ; 32 handshakes par minute et 32 négociations simultanées par adresse sur la gateway | 24 décembre 2026 |
| ECA-25 | V5 §11.1 et ADR-006 §4 : un PSK scellé appartient à une admission, et n'est jamais rendu à une autre | 24 décembre 2026 |
| ECA-39 | V5 §12.3 : plafond strict de 25 h ou 120 Gio, tenu par le pare-feu | 25 décembre 2026 |
| ECA-32, ECA-41 | V5 §12.4 : limite du double saut d'horloge ; 150 secondes de tolérance d'Orion | 24 décembre 2026 |
| ECA-40 | V5 §11.2 : les deux épingles du fichier sont comparées avant d'élever le plancher | 24 décembre 2026 |
| ECA-38 | ROTATION §4.2 : une révocation déjà appliquée est sans effet. Côté gateway, la dernière appliquée depuis le démarrage | 24 décembre 2026 |
