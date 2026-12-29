#!/usr/bin/env bash
# External view of a Helios gateway, run from an operator machine.
# Audit only hosts you are authorized to test.
#
#   bash network-audit.sh <gateway-address> [https-name:port:address ...]
set -uo pipefail

SSH_AUDIT_VERSION=4.0.0
TESTSSL_COMMIT=4f17be931a9d60f3f987975aea8221f1a8eaf7aa # v3.2.5

[ $# -ge 1 ] || { echo "usage: $0 <gateway-address> [name:port:address ...]" >&2; exit 2; }
gateway=$1
shift

umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/helios-network-audit.XXXXXX")
work=$(mktemp -d "${TMPDIR:-/tmp}/helios-network-tools.XXXXXX")
trap 'rm -rf "$work"' EXIT

echo "== ssh-audit"
python3 -m venv "$work/venv" &&
    "$work/venv/bin/pip" install -q "ssh-audit==$SSH_AUDIT_VERSION" &&
    "$work/venv/bin/ssh-audit" -n "$gateway" >"$out/ssh-audit.txt" 2>&1
echo "ssh-audit exit $? (2: warnings, 3: failures)"

if command -v nmap >/dev/null; then
    echo "== nmap"
    nmap -Pn -sT -sV -p- -oN "$out/nmap-tcp.txt" "$gateway" >/dev/null
    echo "nmap exit $?"
else
    echo "nmap SKIPPED: not installed"
fi

if [ $# -gt 0 ]; then
    git init -q "$work/testssl" &&
        git -C "$work/testssl" fetch -q --depth 1 https://github.com/testssl/testssl.sh.git "$TESTSSL_COMMIT" &&
        git -C "$work/testssl" checkout -q FETCH_HEAD &&
        [ "$(git -C "$work/testssl" rev-parse HEAD)" = "$TESTSSL_COMMIT" ] ||
        { echo "testssl download failed" >&2; exit 1; }
    # testssl insists on a DNS client even when the address is given.
    if ! command -v dig >/dev/null && ! command -v host >/dev/null; then
        mkdir "$work/shim" && printf '#!/bin/sh\nexit 0\n' >"$work/shim/host" &&
            chmod +x "$work/shim/host" && PATH="$work/shim:$PATH"
    fi
    for target in "$@"; do
        IFS=: read -r name port address <<<"$target"
        echo "== testssl $name:$port"
        bash "$work/testssl/testssl.sh" --quiet --color 0 --warnings off --nodns=min \
            --ip="$address" --protocols --server-defaults --headers --vulnerable \
            "$name:$port" >"$out/testssl-$name-$port.txt" 2>&1
        echo "testssl exit $?"
    done
fi

echo "Reports in $out"
