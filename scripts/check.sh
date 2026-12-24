#!/usr/bin/env bash
# Socle local de la campagne complète ; la CI utilise des contrôles ciblés.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo '==> Gateway hardening safety checks'
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_gateway_hardening.py'

echo '==> Retired operator tools guard'
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_retired_operator_tools.py'

echo '==> Concordance des versions de toolchain'
PYTHONDONTWRITEBYTECODE=1 python3 scripts/toolchain_pins.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/engineering_docs.py

echo '==> Formatage Rust'
cargo fmt --check

for app in web apps/orion; do
  echo "==> Dépendances verrouillées : $app"
  npm ci --prefix "$app"
  echo "==> Tests frontend : $app"
  npm run test:unit --prefix "$app"
  echo "==> Build frontend : $app"
  npm run build --prefix "$app"
done

echo '==> Analyse Rust, toutes les features'
"$repo_root/scripts/wsl-cargo" clippy --workspace --all-targets --all-features -- -D warnings

echo '==> Analyse Rust, features par défaut'
"$repo_root/scripts/wsl-cargo" clippy --workspace --all-targets -- -D warnings

echo '==> aether sans la feature de signature'
# Le workspace unifie les features : un test d'aether qui appelle une fonction
# signante sans la conditionner compile ici, et casse `cargo test -p aether`
# partout ailleurs. Ce contrôle est le seul à construire aether sans elle.
"$repo_root/scripts/wsl-cargo" test -p aether --lib

echo '==> Tests Rust, toutes les features'
"$repo_root/scripts/wsl-cargo" test --workspace --all-features

echo '==> Tests heliosd, features par défaut'
# La feature `tpm` remplace le TPM simulé par le matériel réel : les tests qui
# exigent le simulateur sont alors ignorés dans le passage précédent. Ce passage
# les exécute avec le simulateur ; le matériel est couvert par la suite matériel.
"$repo_root/scripts/wsl-cargo" test -p heliosd
