# Réécriture d’historique du 2026-12-05

Le 2026-12-05, le responsable de l’environnement a fait réécrire depuis
l’hôte les 21 derniers commits de `docs/verification-formelle-v5`, avant
publication : l’adresse e-mail d’auteur et de committer de 20 commits de B09
a été remplacée par une adresse `noreply` GitHub. Les commits antérieurs,
jusqu’à `716f7ffc` compris, gardent leur SHA.

Contrôlé dans le conteneur le même jour, pour chacune des 21 paires
ci-dessous : arbre identique, même sujet, même nom d’auteur, même date
d’auteur, nouveau SHA ancêtre de la tête. Les empreintes de blobs citées par
les livrables restent valides.

Les livrables et points de reprise de B09 (`B09.md`, en-têtes `repo_sha` et
sections de revue d’`AUD-04`, `AUD-05`, `AUD-06`) ont été recalés sur les
**nouveaux** SHA le même jour, depuis l’hôte (commit `35eedf85`, section
« Réécriture de l’historique » de `B09.md`), parce que `check_implicit.py`
échouait sur un ancien SHA. Les deux tables concordent. Cette table reste la
référence pour lire un ancien SHA rencontré ailleurs. Ne jamais repartir
d’un ancien SHA dans une commande Git : créer les branches de lot depuis le
nom de la branche dédiée.

| Ancien SHA | Nouveau SHA | Sujet (`docs(formal): …`) |
| --- | --- | --- |
| `f3260fa2` | `d87d03dc` | open batch B09 on the WSL2 host |
| `cc603eae` | `d7484046` | register the normative contradictions (AUD-04) |
| `605adf49` | `1f91f7a0` | review the normative contradictions register (AUD-04) |
| `f8510f3d` | `6273c9db` | fix the normative contradictions register after review |
| `694a3684` | `ac71360d` | Merge branch 'formal-v5/aud-04' into formal-v5/aud-04-review |
| `275dd123` | `6f94b62e` | re-review the corrected normative contradictions register |
| `d993dea6` | `d2b0c4b1` | integrate the normative contradictions register and its review (AUD-04) |
| `9636899a` | `818f9004` | register the contract ambiguities (AUD-05) |
| `f0084c4f` | `cb40efc6` | review the contract ambiguities register (AUD-05) |
| `be1c8fa4` | `d7c140f0` | fix the contract ambiguities register after review |
| `ca4bdf1b` | `dfd93632` | Merge branch 'formal-v5/aud-05' into formal-v5/aud-05-review |
| `d5f276c3` | `9cc4539e` | re-review the corrected contract ambiguities register (AUD-05) |
| `11e948ed` | `77e0f45e` | integrate the contract ambiguities register and its review (AUD-05) |
| `876aab33` | `73849a05` | register the implicit requirements (AUD-06) |
| `cfde001c` | `1d477fd9` | review the implicit requirements register (AUD-06) |
| `1696ef40` | `efbcc2a7` | fix the implicit requirements register after review |
| `17345f7f` | `ef9c0d2b` | Merge branch 'formal-v5/aud-06' into formal-v5/aud-06-review |
| `6bcec57c` | `e84891da` | re-review the corrected implicit requirements register |
| `bfa3187c` | `b5c9b908` | integrate the implicit requirements register and its review (AUD-06) |
| `c5a8b9cc` | `0399e0f2` | close batch B09 and hand over to the container |
| `6c1eb43f` | `2ae1f28a` | open batch B10 in the container |
