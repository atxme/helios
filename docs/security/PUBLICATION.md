# Publication du dépôt Helios

Le dépôt public contient le produit, ses protocoles, ses preuves, ses audits
techniques, des vecteurs publics et des exemples fictifs. L’instance de
déploiement et les secrets restent dans l’environnement de l’opérateur.

| Donnée | Emplacement |
| --- | --- |
| Cible SSH, topologie, inventaire, identifiants de machines et noms d’overlays | Configuration locale protégée. Voir [l’exemple opérateur](../../config/operator.env.example). |
| Clés privées, PSK, mots de passe, profils clients, jetons et fichiers de récupération | Stockage prévu par les ADR. Aucun de ces éléments dans Git, une PR, un journal ou un artefact public. |
| Ancres publiques et vecteurs cryptographiques publiables | Code ou fixtures avec provenance. Les identifiants qui relient une clé publique à une instance réelle restent dans la configuration de cette instance. |
| Plans, tickets, captures et rapports | Vérifier corps, noms de fichiers, métadonnées et captures intégrées. Garder la preuve technique, remplacer les coordonnées de l’instance. |
| Autorisations agents et accès MCP | Versions locales ignorées. [Exemple MCP opt-in](../../.mcp.json.example) à copier en `.mcp.json` si nécessaire. |
| Binaires de production et rapports CI | Provenir d’une révision revue. Contrôler le contenu des archives, les métadonnées, les sorties de build et la durée de conservation avant publication. |

Utiliser les domaines réservés `example.com`, `example.net`, `example.org` ou
`.invalid`, les blocs IPv4 du RFC 5737 et le préfixe IPv6 du RFC 3849. Pour un
test dont le contrat exige une adresse RFC 1918, CGNAT ou ULA, utiliser une
adresse fictive qui satisfait le contrat. En présence de données personnelles
de tiers, conserver uniquement les mentions publiques indispensables, notamment
les attributions de licence des dépendances.

## Contrôle avant publication

`Confidentialité du dépôt / Données publiables` analyse l’arborescence et, en
PR ou sur push, les ajouts des commits depuis la base. Il vérifie les secrets
avec Gitleaks et signale aussi les cibles SSH, chemins personnels, domaines et
adresses d’overlays, identifiants matériels, fichiers locaux et secrets
WireGuard littéraux. Il refuse les références d’actions mutables et les runners
non standard dans les workflows du dépôt public. Seuls le chemin, la ligne et
la catégorie d’un signalement sont affichés. Les rapports intermédiaires
masqués sont temporaires. Aucun résultat brut n’est publié.

Pour reproduire le contrôle, utiliser la version de Gitleaks et l’empreinte
indiquées dans le [workflow](../../.github/workflows/publication.yml).

```sh
python3 scripts/check-public-repository.py --gitleaks /chemin/vers/gitleaks
```

Après une qualification indépendante, une exception doit viser une règle, un
fichier et le SHA-256 de la ligne exacte, sans recopier la valeur. Le registre
[des exceptions](../../.github/public-data-exceptions.json) couvre les vecteurs
et placeholders synthétiques vérifiés, les citations d’attribution et les
exemples qui testent un contrat d’adressage ou de format. Il ne contient pas
d’exceptions pour des secrets ou des coordonnées de production. Une modification
du workflow, du scanner ou de ses exceptions exige une revue sécurité.

Les réglages GitHub complètent le contrôle dans le code. Protéger `main` par
des PR approuvées et le statut obligatoire `Données publiables`, refuser le
force-push et la suppression, protéger la création et le déplacement des tags
`v*`, imposer les SHA complets et activer la détection GitHub des secrets et
la protection avant push. Exiger une approbation pour les workflows des forks.
Garder le jeton en lecture et les runners standards pour le dépôt public. Les
identités de signature suivent la [recette privée](ORION-DISTRIBUTION.md).

Un scanner est un filet. Inspecter aussi les nouveaux formats de données, les
archives, les adresses de déploiement, les configurations et les pièces jointes
d’une PR. En cas d’exposition, indiquer uniquement la catégorie, le propriétaire
du secret et l’emplacement à une personne habilitée, puis suivre la
[procédure d’incident et de nettoyage](NETTOYAGE-HISTORIQUE.md).

Constats et périmètre vérifié dans le [rapport d’audit](../audits/CONFIDENTIALITE-DEPOT-PUBLIC.md).
