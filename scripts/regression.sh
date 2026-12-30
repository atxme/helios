#!/usr/bin/env bash
# Campagne de non-régression complète locale ; la CI utilise des contrôles ciblés.
# Les features noyau/TPM sont compilées et testées sans effet réel ; leur recette
# d'exécution reste sur la cible, voir docs/testing/TESTING.md.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
if (( $# )); then
  exec python3 scripts/ci-plan.py --run "$@"
fi
# shellcheck source=scripts/cargo-budget.sh
source scripts/cargo-budget.sh
helios_budget_enter "$PWD"
helios_budget_lock

echo '==> Vérifications rapides communes'
bash "$repo_root/scripts/check.sh"

echo '==> Verrou du Cargo.lock de fuzz'
# fuzz/ est hors de l'espace de travail : son lockfile dérive silencieusement
# quand une version ou une dépendance du workspace change.
if ! cargo +nightly --version >/dev/null 2>&1; then
  echo 'ERREUR : toolchain nightly absente (rustup toolchain install nightly), requise pour fuzz/' >&2
  exit 1
fi
if ! (cd fuzz && cargo +nightly metadata --locked --offline --format-version 1 >/dev/null); then
  echo 'ERREUR : fuzz/Cargo.lock n'"'"'est plus synchronisé avec le workspace ; le régénérer avec : (cd fuzz && cargo +nightly update --workspace --offline) puis le commiter' >&2
  exit 1
fi

for app in web apps/orion; do
  echo "==> Audit de sécurité : $app"
  npm audit --prefix "$app" --audit-level=moderate
done
# Comme la CI : le verrou des outils de fuzzing bloque une fusion lui aussi.
echo '==> Audit de sécurité : fuzz/frontend'
npm audit --prefix fuzz/frontend --audit-level=high

echo '==> Campagne de provisioning post-quantique (dry-run)'
# Monte un daemon isolé et joue la campagne de bout en bout : c'est le seul
# point de la régression qui exerce le chemin complet client -> HTTP ->
# orchestrateur -> plan de données. Les scénarios de plan de données s'y
# déclarent hors de portée : ils exigent la cible (docs/testing/TESTING.md).
bash "$repo_root/scripts/campaign.sh"

echo '==> Refus release du trousseau éditeur de développement'
if HELIOS_PUBLISHER_KEYRING_PATH="$repo_root/crates/aether/publisher-keyring.dev.json" \
  cargo check --release -p aether >/dev/null 2>&1; then
  echo 'ERREUR : le trousseau de développement a été accepté en release' >&2
  exit 1
fi

echo '==> Build release avec trousseau éditeur explicitement fourni'
publisher_test_dir="$(mktemp -d)"
trap 'rm -rf -- "$publisher_test_dir"' EXIT
cargo run --quiet -p helios-publisher -- keygen \
  --key-epoch 4294967295 --output-dir "$publisher_test_dir/keys"
HELIOS_PUBLISHER_KEYRING_PATH="$publisher_test_dir/keys/publisher-keyring.json" \
  cargo check --release -p aether

echo '==> Orion headless : bibliothèque Python contre le binaire réel'
cargo build -p orion --features headless
# La cible partagée est celle que helios_budget_enter exporte ; cargo metadata la rend.
headless_target_dir="$(cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
ORION_HEADLESS_BIN="$headless_target_dir/debug/orion" PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_orion_headless.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_target_campaign_orion.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_orion_coverage_e2e.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_orion_headless_wslenv.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_orion_windows.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_tunnel_profile.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_network_toml_lock.py'
PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover -s scripts/tests -p 'test_network_bootstrap_ssh_source.py'

echo '==> Audit des dépendances Rust'
if ! command -v cargo-audit >/dev/null 2>&1; then
  echo 'cargo-audit absent : cargo install cargo-audit --locked' >&2
  exit 1
fi
cargo audit

echo '==> Politique des dépendances Rust (deny.toml)'
if ! command -v cargo-deny >/dev/null 2>&1; then
  echo 'cargo-deny absent : cargo install cargo-deny --locked' >&2
  exit 1
fi
cargo deny --log-level warn check
# fuzz/ est un workspace à part (toolchain nightly) : même politique. Il ne
# dépend pas de rustables, d'où les wrappers inutilisés tolérés.
cargo deny --log-level warn --manifest-path fuzz/Cargo.toml check -A unused-wrapper
