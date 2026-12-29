# B62, vague 49 : relecture de la fin de D-185 (ECA-82, ECA-83)

Date : 2026-12-29. Relecteur distinct : aucun de ces commits n’est de lui. Rapport transcrit et résumé
par la session hôte. Le relecteur a travaillé par lecture seule ; ce qui a été exécuté l’a été par la
session hôte, et le dit.

| Passe | Commit relu | Verdict | Suite |
| --- | --- | --- | --- |
| 1 | `79e46393` | à corriger | deux phrases fausses, un cas de code et des textes trop larges, suivis par `9d29aab5` et `e6242b37` |
| 2 | `e6242b37` | **tenu** | deux phrases et une limite, suivies par `6ed73d36` (documents seuls) |

## Ce que les passes ont trouvé

- *Passe 1, bloquant* : le VTR citait une régression qui n’avait pas encore réussi. Elle a été rejouée avant
  d’y inscrire son résultat.
- *Passe 1, bloquant* : SRS-ORI-028 disait que l’écran n’écrit rien. C’est faux : l’ouvrir peut promouvoir
  l’identité du poste. Phrase retirée.
- *Passe 1, non bloquant* : avec un état de confiance illisible, l’écran montrait encore l’identité du profil,
  peut-être révoquée. Il n’en montre plus aucune.
- *Passe 1* : pas de garantie affaiblie dans `heliosd peer add` ; `refresh` se comporte comme avant ; aucun
  contrôle de l’essai ne peut cacher une sortie d’urgence ratée.
- *Passe 2* : les constats précédents sont réglés.

Limite acceptée : sur un poste jamais migré depuis l’ancien format, un `trust.json` illisible laisse
l’identité du profil affichée, à côté de l’erreur ; la connexion, elle, est refusée (ECA-83).

## Exécuté par la session hôte

- Essai de bout en bout sur le code de `e6242b37` : dix contrôles sur dix.
- Régression complète à `e6242b37` (VTR-50) : 7 619 tests passés, 0 échec, 16 ignorés. CI verte à `6ed73d36`,
  Windows compris.
- Les deux tests nouveaux échouent sans leur correction.

## Ce qu’aucun essai ne voit

Les attentes de cinq minutes et de six heures dans un tunnel gardé monté ; la reprise d’un parcours
interrompu ; « Couper maintenant » dans ce parcours ; les écrans d’Orion ; une vraie puce TPM, de vraies clés
de sécurité et un poste Windows. L’état d’une autre identité et l’échec d’une promotion, côté écran, sont
établis par lecture seule.
