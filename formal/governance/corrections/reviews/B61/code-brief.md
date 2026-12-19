# B61 : corrections de code (implémenteur)

Campagne de vérification formelle Helios, batch B61 (`FIX-02`). Le classement et le diff
du contrat sont faits et relus. Tu écris **une** correction de code, dont la fiche est
indiquée dans ta mission. Code, commentaires, journaux et commits en **anglais**.

## Cadre

- Worktree : `~/helios-wt/fix-formal-lot5`, branche `fix/formal-lot5`. Tu commites sur
  cette branche seulement ; pas de push, pas de merge.
- Règles du dépôt : `AGENTS.md` racine (lis les sections « Key negotiation », « Identity,
  trust and crypto », « Validation » et celles sur le code Rust). Pas de marqueur `TODO`,
  pas de version modifiée à la main, messages de commit conventionnels en anglais
  (`fix(<crate>): … (D-xx)`), terminés par la ligne
  `Co-Authored-By: Claude <noreply@anthropic.com>`.
- **Builds** : uniquement par `scripts/wsl-cargo …` depuis le worktree, avec
  `CARGO_BUILD_JOBS=2`. Jamais `cargo` nu, jamais `CARGO_TARGET_DIR`. **Une seule commande
  cargo à la fois** (pas de `&`, pas de parallèle). Si une erreur de compilation parle d'un
  champ ou d'un item qui existe pourtant dans le code sous tes yeux, c'est le cache partagé
  entre worktrees : `touch` les sources du crate concerné et relance.
- Pas de sous-agent, pas de réseau hors de ce que cargo télécharge déjà en cache.
- Ne modifie ni le contrat (`docs/`), ni `formal/`, ni l'ADR.

## Méthode (obligatoire, dans cet ordre)

1. Lis la fiche dans `formal/governance/corrections/fixes.yaml` (`rationale`), la section
   correspondante de `formal/governance/corrections/reviews/B61-classement.md`, et
   l'exigence écrite au contrat par le commit `docs(spec): … (D-xx)` de la branche
   (`git log --oneline --grep 'D-xx'`).
2. **Un test qui reproduit l'écart et échoue** sur le code actuel. Lance-le, constate
   l'échec, garde la sortie.
3. Le correctif, minimal. N'élargis pas le périmètre ; ne change pas d'interface publique
   sans nécessité (si tu dois le faire, dis pourquoi).
4. Le test passe ; les tests du crate passent :
   `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/wsl-cargo test -p <crate>`.
5. `scripts/wsl-cargo fmt --all -- --check`, puis
   `CARGO_BUILD_JOBS=2 scripts/wsl-cargo clippy --workspace --all-targets -- -D warnings`
   et la même avec `--all-features` (les deux configurations sont exigées).
6. Commit (test et correctif dans le même commit, ou test puis correctif, au choix).

## Rapport

Écris ton rapport dans le fichier indiqué par ta mission : fiche, commits, test ajouté
(nom, ce qu'il vérifie), sortie de l'échec avant correctif, sortie des tests après,
fmt et les deux clippy, ce que tu n'as pas pu faire. Réponse finale courte : statut
(DONE, DONE_WITH_CONCERNS, BLOCKED, NEEDS_CONTEXT), commits, une ligne de tests,
préoccupations.
