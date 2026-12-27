#!/usr/bin/env bash
# Runs the Orion trials on the real WireGuard driver of Linux (VTP-SYS-12): one
# isolated network namespace per trial, nothing of this machine is changed.
#
#   scripts/orion-driver-trial.sh [test binary of orion-core]
set -euo pipefail

cd "$(dirname "$0")/.."
binary=${1:-}
if [ -z "$binary" ]; then
    binary=$(${CARGO:-scripts/wsl-cargo} test --locked -p orion-core --all-features --lib --no-run 2>&1 |
        tee /dev/stderr | sed -n 's/.*Executable unittests [^(]*(\(.*\)).*/\1/p' | tail -n 1)
fi
[ -x "$binary" ] || { echo "no test binary: $binary" >&2; exit 1; }

logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
mapfile -t trials < <("$binary" --ignored --list 2>/dev/null |
    sed -n 's/^\(backend::\(tests::real_driver::\|wireguard::tests::the_driver_\).*\): test$/\1/p')
[ "${#trials[@]}" -gt 0 ] || { echo "the binary holds no trial" >&2; exit 1; }

declare -A running
for trial in "${trials[@]}"; do
    # shellcheck disable=SC2016 # expanded by the inner shell
    timeout 240 unshare -rnm sh -ec '
        mount -t sysfs none /sys
        mount -t tmpfs none /run
        ip link set lo up
        ip link add phy type dummy
        ip link set phy up
        ip addr add 192.0.2.2/24 dev phy
        ip route add default via 192.0.2.1
        exec "$0" --ignored --exact "$1" --nocapture' \
        "$binary" "$trial" >"$logs/${trial##*:}" 2>&1 &
    running[$trial]=$!
done

failed=0
for trial in "${trials[@]}"; do
    name=${trial##*:}
    if wait "${running[$trial]}" && grep -q '^test result: ok. 1 passed' "$logs/$name"; then
        echo "ok      $name"
    else
        echo "FAILED  $name"
        cat "$logs/$name"
        failed=1
    fi
done
exit "$failed"
