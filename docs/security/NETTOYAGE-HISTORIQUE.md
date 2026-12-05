# Procédure de nettoyage de l’historique Git

**État de cette procédure**. Les suppressions d’artefacts autorisées sont
consignées dans le [rapport d’audit](../audits/CONFIDENTIALITE-DEPOT-PUBLIC.md).
La réécriture de l’historique, les suppressions de références, les révocations
et les mises à jour forcées requièrent une autorisation explicite.

1. **Qualifier le périmètre.** Conserver une liste privée et masquée des refs,
   chemins, objets et IDs d’artefacts concernés. Distinguer une valeur
   révoquable, une coordonnée d’infrastructure et un élément public légitime.
   Examiner séparément les commits locaux absents du dépôt public. Éviter de
   les pousser tels quels lorsqu’ils introduisent des informations retirées
   dans un commit ultérieur.
2. **Contenir avant de réécrire.** Pour un secret avéré, faire approuver la
   rotation ou la révocation par son propriétaire et la réaliser selon l’ADR
   applicable. Traiter les accès de la station de signature selon le journal
   de la station et l’inventaire des signatures. Consigner le type et l’état,
   jamais la valeur. Mettre les mainteneurs d’accord sur un gel de publication.
3. **Préparer un essai isolé.** Créer un miroir neuf des références approuvées
   et une sauvegarde chiffrée hors du dépôt. Relever les pointes des branches
   et tags. Appliquer `git filter-repo --sensitive-data-removal` uniquement au
   miroir d’essai, avec un fichier local protégé de substitutions ciblées et
   des exclusions de chemin pour les configurations strictement locales.
   Inclure les variantes concernées dans les messages, chemins et références
   annotées. Mesurer l’impact sur les tags, signatures de commits et attestations,
   puis revalider les artefacts destinés à être distribués.
4. **Comparer et valider avant tout push.** Vérifier les refs et arbres attendus,
   les liens de documentation, l’état de la version et les checks de projet.
   Rejouer Gitleaks en masquage intégral, TruffleHog sans vérification distante,
   et la recherche contextuelle sur toutes les refs du miroir. Comparer les
   résultats avec l’inventaire privé. Faire approuver le plan des refs à remplacer,
   le maintien des protections et la procédure de retour arrière.
5. **Publier après autorisation.** Faire remplacer seulement les refs
   explicitement approuvées, avec vérification de leur ancienne pointe.
   Recréer les signatures ou tags requis selon le registre de distribution,
   réparer les liens et accords de publication, et réactiver les protections.
   Supprimer séparément les artefacts ou journaux concernés après conservation
   des preuves autorisée. Un changement Git ne retire pas ces fichiers.
6. **Vérifier la surface publique.** Cloner à neuf depuis GitHub et relancer les
   contrôles. Examiner les refs de PR, forks, caches de vues GitHub, archives,
   packages et liens de livraison. Solliciter GitHub Support pour les objets
   sensibles encore accessibles et coordonner avec les propriétaires de forks.
   Demander aux collaborateurs de repartir sur un clone propre pour éviter une
   réintroduction depuis un ancien clone. Les copies déjà téléchargées
   restent hors du contrôle du dépôt.

Consulter la procédure GitHub de [suppression de données sensibles](https://docs.github.com/fr/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).
