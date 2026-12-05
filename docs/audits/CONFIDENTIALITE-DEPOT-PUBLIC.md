# Audit de confidentialité du dépôt public

- **Date** 5 décembre 2026
- **Base** `1ac9f6c8` et références accessibles du dépôt GitHub
- **Remédiation** branche `security/public-repository-sanitization`

## Résultats par criticité

| Niveau | Constat et emplacement | Remédiation ou action restante |
| --- | --- | --- |
| Élevé | Le workflow de release public pouvait sélectionner une station Windows de signature. À la date de l’audit, `main` était sans protection, aucun ruleset n’était actif et l’environnement de signature exigeait zéro approbation sans restriction de référence. Aucun runner de dépôt n’était enregistré. Un ancien job self-hosted de release avait le statut annulé. | Retrait du ciblage self-hosted du workflow public. Le workflow MSI et ses vérifications Authenticode restent disponibles pour un miroir privé protégé. Confirmer l'historique d'accès à la station auprès de son opérateur avant toute réactivation. |
| Élevé | La cible SSH par défaut et les coordonnées de l’instance se recoupaient entre scripts, documentation, tests, configuration d’agent et Git. Ce rapprochement identifiait des chemins de gestion et des pairs. | Cible fournie par argument ou environnement, exemples fictifs, réglages d’agent retirés du suivi. L’historique public et les artefacts déjà publiés demandent une intervention séparée. |
| Moyen | Des fichiers contenaient des contacts personnels, chemins de poste, noms de machines, un nom de tailnet, des coordonnées d’overlay et des ancres ou empreintes publiques rattachées à l’instance. Les rapports de couverture rendaient aussi certaines références consultables. | Remplacement par des exemples, anonymisation de la fixture réseau et ajout du contrôle contextuel. Les données cryptographiques publiques de test restent publiables. |
| Moyen | Les actions de CI utilisaient des tags mutables. Actions autorisait tous les fournisseurs sans exiger d’empreinte complète. GitHub Secret Scanning et Push Protection étaient désactivés. L’approbation des workflows de forks couvrait les primo-contributeurs. | Références de toutes les actions par SHA complet, désactivation de la persistance des identifiants checkout, contrôle de publication à rendre obligatoire côté GitHub. Les protections doivent être activées avec un compte habilité. |
| Information | Le jeton Actions était en lecture par défaut. Les workflows de PR utilisaient `pull_request` sur runners GitHub, sans `pull_request_target`. La CI de release gateway ne signait pas le bundle. | Conserver ces frontières. Le trousseau public d’éditeur reste une entrée de build externe. |

Aucun secret de production confirmé dans le périmètre analysé. Cette conclusion
ne couvre ni la station de signature elle-même, ni les copies et rétentions
externes au dépôt.

## Cartographie

| Surface | Exposition ou résultat |
| --- | --- |
| Sources et scripts | Cible SSH dans l’assistant de déploiement, exemples de commande et de chemin, métadonnées de mainteneur et références aux postes. Les paramètres qui identifient l’instance sortent du dépôt via l’environnement et les fichiers locaux. |
| Documentation, spécifications, plans et maquettes | Identifiants d’exploitation, commandes de recette copiées et coordonnées de laboratoire. Les exigences, preuves, scénarios, audits et décisions d’architecture restent accessibles. |
| Configuration et données de tests | Le modèle de réseau et une fixture de persistance reproduisaient des données d’instance. Les IP de pair, clés publiques de la fixture, empreintes et libellés ont été remplacés en gardant la forme et les assertions de persistance, d’adressage et de routage. |
| Agents, MCP et développement | Deux fichiers personnels suivis, dont une liste d’autorisations de commandes et la configuration active du serveur MCP. Remplacés par des exclusions Git et un exemple MCP opt-in. |
| Git et métadonnées | 1 725 commits et 9 697 blobs uniques, dont 9 binaires, couverts sur les refs atteignables du miroir public et des branches, références distantes locales et tags locaux. GitHub exposait 3 branches, 1 tag et aucune PR. Les deux adresses de métadonnées auteur/committer relevaient de domaines GitHub noreply ou d’exemple. |
| CI et livraison historique | 204 exécutions visibles à l’inventaire. Analyse des 11 artefacts non expirés accessibles, soit 10 435 membres, et inventaire des 14 exécutions de release. Aucune GitHub Release ni aucun fichier attaché à une release au moment du contrôle. |
| Artefacts à traiter | Le contrôle contextuel a trouvé l’identifiant opérateur dans 6 artefacts de couverture et une adresse de pair dans un artefact. Ces catégories peuvent se recouper. Les fichiers restent accessibles selon leur rétention et les droits GitHub. |

Les rapports d’analyse affichent exclusivement les catégories et emplacements.
Les fragments d’audit qui contenaient les valeurs ne font pas partie des
livrables publiables.

## Scanners et qualification

- **Gitleaks 8.30.1**, vérifié par empreinte de distribution, a signalé dans
  l’historique 13 occurrences de clé générique sur 6 commits. Il s’agit de
  valeurs de tests ou de placeholders. Huit signalements de ce type restaient
  dans les sources, avec exceptions liées aux lignes exactes. Aucun
  signalement Gitleaks dans les artefacts actifs analysés.
- **TruffleHog 3.100.1**, vérifié par empreinte et lancé avec
  `--no-verification`, a signalé quatre occurrences URI dans des sources
  de tests ou exemples, trois dans l’arbre corrigé et six dans les extraits
  de code de rapports de couverture Orion. Aucun appel de validation de credential n’a eu lieu.
- **Analyse contextuelle** des fichiers actifs et du miroir Git, des archives
  disponibles et des paramètres GitHub en lecture seule. Des données
  d’exploitation non secrètes et les surfaces de l’instance ont été confirmées.
- Les scanners automatisés peuvent manquer les secrets sans signature connue,
  encodés ou présents dans des données opaques. Le périmètre se limite aux
  objets et artefacts accessibles au moment de l’audit. Il exclut les contenus
  expirés, les secrets GitHub, les clés privées de production et l’état du poste
  de signature. Les contrôles de disponibilité et d’intégrité de l’instance
  de production n’ont pas été exécutés.

## Rotation et suites

| Famille | Décision |
| --- | --- |
| Clés privées WireGuard, PSK, jetons et mots de passe | Aucune rotation déclenchée par un constat confirmé. Les vecteurs de tests ne donnent aucun accès de production. |
| Clés privées éditeur Ed25519 et ML-DSA-65, clés de récupération et CA privées | Aucune exposition confirmée. L’identification d’ancres publiques ne justifie pas une révocation. |
| Clé Authenticode de la station Orion | Compromission non établie. Vérifier les traces de la station, les accès au runner et les signatures émises avant de décider d’une révocation ou d’un changement de certificat. |
| Coordonnées et inventaires publiés | Corriger les sources et retirer les copies selon la [procédure de nettoyage](../security/NETTOYAGE-HISTORIQUE.md), après autorisation. |

La [politique de publication](../security/PUBLICATION.md) décrit les contrôles
à rendre obligatoires côté GitHub. L’état des protections distant est un
constat, sans modification à ce stade. Le nettoyage de l’historique,
la suppression d’artefacts, les révocations et la requalification d’une
station Windows restent des opérations séparées.

Le contrôle de la plage partant de `origin/main` a confirmé quatre occurrences
d’adresses d’overlay dans l’historique des commits locaux qui précèdent cette
remédiation. Elles sont absentes de l’arbre corrigé. Publier cette branche telle
quelle publierait aussi ces commits. Préparer une intégration qui conserve les
changements courants sans exposer ces révisions, ou traiter cet historique
après autorisation.


## Validation des corrections

| Vérification | Résultat |
| --- | --- |
| `bash scripts/regression.sh` | Réussie. Clippy, tests Rust toutes fonctionnalités et avec TPM simulé, 870 tests frontend, builds web, campagne dry-run de provisioning et de distribution, Orion headless et audits. RustSec signale huit avertissements non bloquants. |
| `scripts/wsl-cargo test -p aether --lib config::tests` | 74 tests passés sur la version finale de la fixture réseau. |
| `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests` | 203 tests exécutés, dont un ignoré. Les cinq tests du contrôle de publication sont passés. |
| `python3 scripts/check-public-repository.py --gitleaks /chemin/vers/gitleaks` | Zéro signalement non qualifié sur l’arbre corrigé. Un test isolé vérifie qu’un jeton fictif supprimé dans un commit ultérieur reste détecté et masqué. |
| `actionlint -shellcheck= -pyflakes=` et `bash -n` | Workflows publics, modèle de signature privé et syntaxe des scripts shell modifiés validés localement. |

Une exécution GitHub sur la branche publiée et une qualification du MSI sur
la station privée restent nécessaires avant la prochaine livraison Orion.
