#!/usr/bin/env bash
# Socle local de la campagne complète ; la CI utilise des contrôles ciblés.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

apps=(web apps/orion)
packages=(--workspace)
if (( $# )); then
  [[ $1 == --selected ]] || exit 2
  shift
  apps=()
  while [[ ${1:-} != -- ]]; do
    case "${1:-}" in
      web|apps/orion) apps+=("$1") ;;
      *) exit 2 ;;
    esac
    shift
  done
  shift
  packages=("$@")
fi

echo '==> Gateway hardening safety checks'
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_gateway_hardening.py'

echo '==> Retired operator tools guard'
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_retired_operator_tools.py'

echo '==> Concordance des versions de toolchain'
PYTHONDONTWRITEBYTECODE=1 python3 scripts/toolchain_pins.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/engineering_docs.py

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_ci_plan.py'
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests -p 'test_build_scripts.py'

if (( ${#packages[@]} )); then
  echo '==> Formatage Rust'
  cargo fmt --check
fi

for app in "${apps[@]}"; do
  echo "==> Dépendances verrouillées : $app"
  npm ci --prefix "$app"
  echo "==> Tests frontend : $app"
  npm run test:unit --prefix "$app"
  echo "==> Build frontend : $app"
  npm run build --prefix "$app"
done

(( ${#packages[@]} )) || exit 0

includes_package() {
  [[ ${packages[0]} == --workspace || " ${packages[*]} " == *" -p $1 "* ]]
}

echo '==> Analyse Rust, toutes les features'
"$repo_root/scripts/wsl-cargo" clippy "${packages[@]}" --all-targets --all-features -- -D warnings

echo '==> Analyse Rust, features par défaut'
"$repo_root/scripts/wsl-cargo" clippy "${packages[@]}" --all-targets -- -D warnings

if includes_package aether; then
  echo '==> aether sans la feature de signature'
  # Le workspace unifie les features : un test d'aether qui appelle une fonction
  # signante sans la conditionner compile ici, et casse `cargo test -p aether`
  # partout ailleurs. Ce contrôle est le seul à construire aether sans elle.
  "$repo_root/scripts/wsl-cargo" test -p aether --lib
fi

echo '==> Tests Rust, toutes les features'
"$repo_root/scripts/wsl-cargo" test "${packages[@]}" --all-features

if includes_package heliosd; then
  echo '==> Tests heliosd, features par défaut'
  # La feature `tpm` remplace le TPM simulé par le matériel réel : les tests qui
  # exigent le simulateur sont alors ignorés dans le passage précédent. Ce passage
  # les exécute avec le simulateur ; le matériel est couvert par la suite matériel.
  "$repo_root/scripts/wsl-cargo" test -p heliosd
fi

if includes_package helios; then
  echo '==> Commandes livrées de helios, features par défaut'
  # La feature `laboratory` ajoute une commande interdite dans un binaire livré.
  "$repo_root/scripts/wsl-cargo" test -p helios --test shipped_cli
fi
