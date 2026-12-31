#!/usr/bin/env bash
# Reproducible Helios and Orion coverage.
#
# Rust coverage compiles every feature on the host. It therefore covers the
# non-Windows refusal paths, but never Win32 code excluded by cfg(windows), nor
# real TPM, Netlink, kernel WireGuard or WireGuard-NT effects.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

usage() {
  cat <<'USAGE'
Usage: scripts/coverage.sh [--rust-only] [--view workspace|libraries] [--output-dir PATH]
       scripts/coverage.sh --e2e [--output-dir PATH]
With no options, run the existing Rust and Orion UI coverage pipeline.
--e2e measures Orion end to end: instrumented `orion --headless` sessions
(dry-run, plus a real one against the gateway when ORION_HEADLESS_VAULT_DIR,
ORION_HEADLESS_VAULT_KEY and ORION_HEADLESS_PROFILE are set), merged with the
Orion unit tests. Reports go to PATH/e2e.
USAGE
}

rust_only=0
e2e=0
view_given=0
view=workspace
output_dir="$repo_root/target/coverage"
freeze_args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --rust-only) rust_only=1; freeze_args=(--frozen); shift ;;
    --e2e) e2e=1; shift ;;
    --view) [ "$#" -ge 2 ] || { echo '--view requires workspace or libraries' >&2; exit 2; }; view="$2"; view_given=1; shift 2 ;;
    --output-dir) [ "$#" -ge 2 ] || { echo '--output-dir requires a path' >&2; exit 2; }; output_dir="$2"; shift 2 ;;
    *) echo "unknown coverage option: $1" >&2; exit 2 ;;
  esac
done
case "$view" in workspace|libraries) ;; *) echo 'view must be workspace or libraries' >&2; exit 2 ;; esac
if [ "$e2e" = 1 ] && { [ "$rust_only" = 1 ] || [ "$view_given" = 1 ]; }; then
  echo '--e2e only combines with --output-dir' >&2
  exit 2
fi
if [ "$rust_only" = 1 ]; then
  export CARGO_NET_OFFLINE=true npm_config_offline=true
fi
# shellcheck source=scripts/cargo-budget.sh
source scripts/cargo-budget.sh
helios_budget_enter "$repo_root"
helios_budget_lock

if [ "${HELIOS_AUDIT_LOCK_HELD:-0}" != 1 ]; then
  target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
  mkdir -p "$target_dir"
  exec 8>"$target_dir/.helios-audit.lock"
  flock 8
fi

if [ "$rust_only" = 1 ] && [ "${HELIOS_AUDIT_FRONTENDS_PREFLIGHTED:-0}" != 1 ]; then
  python3 scripts/audit-collect.py preflight --root "$repo_root" --view "$view"
fi

if ! scripts/wsl-cargo llvm-cov --version >/dev/null 2>&1; then
  echo 'cargo-llvm-cov is missing: cargo install cargo-llvm-cov --locked' >&2
  exit 1
fi

if [ "$e2e" = 1 ]; then
  e2e_root="$output_dir/e2e"
  llvm_target="$CARGO_TARGET_DIR/llvm-cov-target"
  instrumented="$llvm_target/debug/orion"
  mkdir -p "$e2e_root"
  rm -rf "$e2e_root/profraw" "$e2e_root/html"
  mkdir -p "$e2e_root/profraw"

  echo '==> Instrumented headless Orion'
  scripts/wsl-cargo llvm-cov clean --profraw-only
  # `cargo llvm-cov` has no build-only command for a binary: run it with no
  # session token, so that it stops at once on the missing token, before the
  # window and its development server. That refusal proves the headless
  # feature is in the binary.
  build_status=0
  env -u ORION_HEADLESS_TOKEN scripts/wsl-cargo llvm-cov run --no-report -p orion --bin orion --all-features -- --headless \
    >"$e2e_root/build.log" 2>&1 || build_status=$?
  if [ ! -x "$instrumented" ] || ! grep -q 'ORION_HEADLESS_TOKEN' "$e2e_root/build.log"; then
    echo "instrumented Orion build failed (status $build_status), see $e2e_root/build.log" >&2
    exit 1
  fi
  scripts/wsl-cargo llvm-cov clean --profraw-only

  # The real session needs CAP_NET_ADMIN, which the sudoers rule of the
  # headless campaign grants on one literal path: the debug binary of the
  # Cargo cache. The ordinary binary there is moved aside (a rename works
  # even while it runs) and put back at exit, so that Cargo still finds the
  # file it built.
  real_args=()
  if [ -n "${ORION_HEADLESS_VAULT_DIR:-}${ORION_HEADLESS_VAULT_KEY:-}${ORION_HEADLESS_PROFILE:-}" ]; then
    real_binary="$CARGO_TARGET_DIR/debug/orion"
    saved_binary="$real_binary.before-e2e"
    if [ -e "$saved_binary" ]; then
      echo "$saved_binary exists: an earlier --e2e run was interrupted; put it back as $real_binary or delete it" >&2
      exit 1
    fi
    mkdir -p "$CARGO_TARGET_DIR/debug"
    restore_real_binary() {
      rm -f "$real_binary"
      if [ -e "$saved_binary" ]; then mv "$saved_binary" "$real_binary"; fi
    }
    trap restore_real_binary EXIT
    if [ -e "$real_binary" ]; then mv "$real_binary" "$saved_binary"; fi
    cp "$instrumented" "$real_binary"
    sudo -n "$(command -v setcap || echo /usr/sbin/setcap)" cap_net_admin+ep "$real_binary"
    real_args=(--real-binary "$real_binary")
  fi

  echo '==> Headless sessions'
  LLVM_PROFILE_FILE="$llvm_target/orion-e2e-%p-%m.profraw" \
    python3 scripts/orion_coverage_e2e.py sessions --binary "$instrumented" "${real_args[@]}"
  scripts/wsl-cargo llvm-cov report --json --summary-only --output-path "$e2e_root/e2e.json"
  # Set the session profiles aside: the unit report must not count them.
  find "$llvm_target" -maxdepth 1 -name '*.profraw' -exec mv -t "$e2e_root/profraw" {} +

  echo '==> Orion unit tests'
  scripts/wsl-cargo llvm-cov --no-report -p orion-core -p orion-engine -p orion --all-features
  scripts/wsl-cargo llvm-cov report --json --summary-only --output-path "$e2e_root/unit.json"

  echo '==> Merged report'
  find "$e2e_root/profraw" -maxdepth 1 -name '*.profraw' -exec cp -t "$llvm_target" {} +
  scripts/wsl-cargo llvm-cov report --json --summary-only --output-path "$e2e_root/merged.json"
  scripts/wsl-cargo llvm-cov report --html --output-dir "$e2e_root/html"
  python3 scripts/orion_coverage_e2e.py compare --root "$repo_root" \
    --unit "$e2e_root/unit.json" --e2e "$e2e_root/e2e.json" --merged "$e2e_root/merged.json" \
    --output "$e2e_root/summary.txt"
  exit 0
fi

report_root="$output_dir"
rust_json="$report_root/workspace.json"
mkdir -p "$report_root"

echo '==> Rust workspace coverage, all features'
if [ "$view" = workspace ]; then
  scripts/wsl-cargo llvm-cov --workspace --all-features "${freeze_args[@]}" --json --output-path "$rust_json" --quiet
else
  scripts/wsl-cargo llvm-cov --workspace --lib --all-features "${freeze_args[@]}" --json --output-path "$rust_json" --quiet
fi

if [ "$rust_only" = 1 ]; then
  echo '==> Rust LCOV report'
  scripts/wsl-cargo llvm-cov report --lcov --output-path "$report_root/workspace.lcov"
fi

echo '==> Rust HTML report'
scripts/wsl-cargo llvm-cov report --html --output-dir "$report_root/rust-html"

if [ "$rust_only" = 1 ]; then
  exit 0
fi
ui_summary="$report_root/orion-ui/coverage-summary.json"

echo '==> Orion UI coverage'
npm run test:coverage --prefix apps/orion

echo '==> Product split summary'
node scripts/coverage-summary.mjs "$rust_json" "$ui_summary"
