#!/usr/bin/env bash
# Installs the formal campaign tools on the WSL2 host, without the dev
# container (DEC-20). Same versions and SHA-256 as
# .devcontainer/formal-v5/Dockerfile, which stays the reference: change a pin
# there first, then here. Everything lands under the user's home, no root.
#
#   bash formal/governance/tools-pin/install-host.sh
#
# Prefix: $FORMAL_TOOLS (default ~/.local/opt/helios-formal); launchers go to
# ~/.local/bin. System packages the script cannot install (ProVerif needs
# OCaml) are reported at the end; the script never calls sudo.
set -euo pipefail

TAMARIN_VERSION=1.12.0
TAMARIN_SHA256=201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6
MAUDE_VERSION=3.5.1
MAUDE_SHA256=72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c
PROVERIF_VERSION=2.05
PROVERIF_SHA256=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
TLA_VERSION=1.7.4
TLA_SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
APALACHE_VERSION=0.62.4
APALACHE_SHA256=b781b53bba32fac14ac2e02b0332e1dc2edc64cb7b850c0608d8142cc7aa2ef4
TCHECKER_VERSION=0.8
TCHECKER_SHA256=8ff847bf8105fbe662ae3c19fd2b70c555f5fa5f5e6f6314170a3fe058aa70e2
KANI_VERSION=0.68.0
KANI_SHA256=32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3

prefix="${FORMAL_TOOLS:-$HOME/.local/opt/helios-formal}"
bin="$HOME/.local/bin"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$prefix" "$bin"
missing=()

# fetch <url> <sha256> <file> [mirror]: download, fall back to the mirror,
# refuse any checksum mismatch.
fetch() {
    get() { curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 "$1" -o "$2"; }
    get "$1" "$3" || { [ -n "${4:-}" ] && get "$4" "$3"; }
    echo "$2  $3" | sha256sum -c --quiet -
}

# launcher <name> <body>: a small wrapper in ~/.local/bin.
launcher() {
    printf '#!/bin/sh\n%s\n' "$2" > "$bin/$1"
    chmod 0755 "$bin/$1"
}

need() { command -v "$1" >/dev/null 2>&1 || missing+=("$1 ($2)"); }
# The container runs Java 21; the host default may be newer. Pin 21 for TLC
# and Apalache so the runs stay comparable.
java_home="${FORMAL_JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
[ -x "$java_home/bin/java" ] || missing+=("Java 21 (paquet openjdk-21-jre-headless : TLC, Apalache)")
need unzip "paquet unzip : Maude"

if [ ! -x "$prefix/tamarin/tamarin-prover" ]; then
    echo "==> Tamarin $TAMARIN_VERSION"
    fetch "https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz" \
        "$TAMARIN_SHA256" "$work/tamarin.tgz"
    mkdir -p "$prefix/tamarin"
    tar xzf "$work/tamarin.tgz" -C "$prefix/tamarin" tamarin-prover
fi
if [ ! -x "$prefix/maude/maude" ]; then
    echo "==> Maude $MAUDE_VERSION"
    fetch "https://github.com/maude-lang/Maude/releases/download/Maude${MAUDE_VERSION}/Maude-${MAUDE_VERSION}-linux-x86_64.zip" \
        "$MAUDE_SHA256" "$work/maude.zip"
    mkdir -p "$prefix/maude"
    unzip -q -o "$work/maude.zip" -d "$prefix/maude"
    chmod +x "$prefix/maude/maude"
fi
# Tamarin prints Unicode and needs Maude's prelude next to the binary.
launcher maude "export MAUDE_LIB=\"$prefix/maude\"; exec \"$prefix/maude/maude\" \"\$@\""
launcher tamarin-prover "export LANG=C.UTF-8 LC_ALL=C.UTF-8 MAUDE_LIB=\"$prefix/maude\" PATH=\"$bin:\$PATH\"; exec \"$prefix/tamarin/tamarin-prover\" \"\$@\""

if [ ! -x "$prefix/proverif/proverif" ]; then
    if command -v ocamlopt >/dev/null 2>&1 || command -v ocamlc >/dev/null 2>&1; then
        echo "==> ProVerif $PROVERIF_VERSION"
        fetch "https://bblanche.gitlabpages.inria.fr/proverif/proverif${PROVERIF_VERSION}.tar.gz" \
            "$PROVERIF_SHA256" "$work/proverif.tgz" \
            "https://opam.ocaml.org/cache/sha256/${PROVERIF_SHA256:0:2}/${PROVERIF_SHA256}"
        tar xzf "$work/proverif.tgz" -C "$work"
        (cd "$work/proverif${PROVERIF_VERSION}" && ./build -nointeract)
        mkdir -p "$prefix/proverif"
        install -m 0755 "$work/proverif${PROVERIF_VERSION}/proverif" "$prefix/proverif/proverif"
    else
        missing+=("ocaml (paquet ocaml, ocaml-nox avant Ubuntu 26.04 : construction de ProVerif)")
    fi
fi
[ -x "$prefix/proverif/proverif" ] && ln -sf "$prefix/proverif/proverif" "$bin/proverif"

# The jar is used as downloaded, so its checksum is also what says whether an
# installed one can be kept. It reaches $prefix only after the check.
if ! echo "$TLA_SHA256  $prefix/tla/tla2tools.jar" | sha256sum -c --status - 2>/dev/null; then
    echo "==> TLA+ tools $TLA_VERSION"
    mkdir -p "$prefix/tla"
    rm -f "$prefix/tla/tla2tools.jar"
    fetch "https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar" \
        "$TLA_SHA256" "$work/tla2tools.jar"
    mv "$work/tla2tools.jar" "$prefix/tla/tla2tools.jar"
fi
# The host has 15 GiB, not the container's 30: TLC defaults to 6 GiB of heap.
launcher tlc "exec \"$java_home/bin/java\" \${TLC_JAVA_OPTS:--Xmx6g -XX:+UseParallelGC} -cp \"$prefix/tla/tla2tools.jar\" tlc2.TLC \"\$@\""

if [ ! -d "$prefix/apalache-$APALACHE_VERSION" ]; then
    echo "==> Apalache $APALACHE_VERSION"
    fetch "https://github.com/apalache-mc/apalache/releases/download/v${APALACHE_VERSION}/apalache-${APALACHE_VERSION}.tgz" \
        "$APALACHE_SHA256" "$work/apalache.tgz"
    tar xzf "$work/apalache.tgz" -C "$prefix"
fi
launcher apalache-mc "export JAVA_HOME=\"$java_home\" PATH=\"$java_home/bin:\$PATH\"; exec \"$prefix/apalache-$APALACHE_VERSION/bin/apalache-mc\" \"\$@\""

if [ ! -d "$prefix/tchecker-$TCHECKER_VERSION" ]; then
    echo "==> TChecker $TCHECKER_VERSION"
    fetch "https://github.com/ticktac-project/tchecker/releases/download/v${TCHECKER_VERSION}/tchecker-Linux_x86_64-${TCHECKER_VERSION}.tar.gz" \
        "$TCHECKER_SHA256" "$work/tchecker.tgz"
    tar xzf "$work/tchecker.tgz" -C "$prefix"
fi
for tool in "$prefix/tchecker-$TCHECKER_VERSION/bin/"*; do
    ln -sf "$tool" "$bin/$(basename "$tool")"
done

if ! cargo kani --version 2>/dev/null | grep -q "$KANI_VERSION"; then
    echo "==> Kani $KANI_VERSION"
    fetch "https://github.com/model-checking/kani/releases/download/kani-${KANI_VERSION}/kani-${KANI_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
        "$KANI_SHA256" "$work/kani-bundle.tar.gz"
    CARGO_BUILD_JOBS=2 cargo install --locked kani-verifier --version "$KANI_VERSION"
    cargo kani setup --use-local-bundle "$work/kani-bundle.tar.gz"
fi

case ":$PATH:" in *":$bin:"*) ;; *) missing+=("PATH : ajouter $bin") ;; esac
if [ "${#missing[@]}" -gt 0 ]; then
    echo
    echo "Manque sur l'hôte :"
    printf '  - %s\n' "${missing[@]}"
    exit 1
fi
echo "Outils installés sous $prefix ; lancer verify-tools-host."
