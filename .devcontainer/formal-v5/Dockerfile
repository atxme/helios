# Execution environment for the Helios–Orion v5 formal verification campaign.
# Every tool is pinned by version and SHA-256; TOOLS-PIN records this image's
# digest and the tool outputs of verify-tools. All tools are free software;
# their licenses are listed in README.md next to this file.
FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04@sha256:d94c97dd9cacf183d0a6fd12a8e87b526e9e928307674ae9c94139139c0c6eae

ARG TAMARIN_VERSION=1.12.0
ARG TAMARIN_SHA256=201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6
ARG MAUDE_VERSION=3.5.1
ARG MAUDE_SHA256=72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c
ARG PROVERIF_VERSION=2.05
ARG PROVERIF_SHA256=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
ARG TLA_VERSION=1.7.4
ARG TLA_SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
ARG APALACHE_VERSION=0.62.4
ARG APALACHE_SHA256=b781b53bba32fac14ac2e02b0332e1dc2edc64cb7b850c0608d8142cc7aa2ef4
ARG TCHECKER_VERSION=0.8
ARG TCHECKER_SHA256=8ff847bf8105fbe662ae3c19fd2b70c555f5fa5f5e6f6314170a3fe058aa70e2
ARG KANI_VERSION=0.68.0
ARG KANI_SHA256=32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3
# Rust and Node match tools/build-env/Dockerfile (scripts/toolchain_pins.py).
# Fuzzing uses the floating nightly, like .github/workflows/fuzz.yml; verify-tools
# prints the nightly actually installed.
ARG RUST_VERSION=1.100.0
ARG NODE_VERSION=26.13.1
ARG NODE_SHA256=5c063e46bab0fbc1c17cc445d7ff129cbdcd0471be6ed83b6ab864f8143bc864
ARG CARGO_FUZZ_VERSION=0.13.2
ARG CARGO_AUDIT_VERSION=0.22.2

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git graphviz jq libboost-dev \
        ocaml-nox openjdk-21-jre-headless pkg-config python3 python3-yaml \
        unzip util-linux xz-utils \
        clang libclang-dev cmake \
        libssl-dev libudev-dev libdbus-1-dev \
        libmnl-dev libnftnl-dev libtss2-dev \
        libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev \
        libayatana-appindicator3-dev libglib2.0-dev patchelf \
    && rm -rf /var/lib/apt/lists/*

# Tamarin prints Unicode and needs Maude's prelude next to the binary.
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    MAUDE_LIB=/opt/maude

WORKDIR /tmp/tools
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# fetch <url> <sha256> <file> [mirror]: download, falling back to the mirror,
# and refuse any checksum mismatch.
RUN printf '%s\n' '#!/bin/sh' 'set -eu' \
        'get() { curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 "$1" -o "$2"; }' \
        'get "$1" "$3" || { [ -n "${4:-}" ] && get "$4" "$3"; }' \
        'echo "$2  $3" | sha256sum -c -' > /usr/local/bin/fetch \
    && chmod +x /usr/local/bin/fetch

RUN fetch "https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz" "${TAMARIN_SHA256}" tamarin.tgz \
    && tar xzf tamarin.tgz -C /usr/local/bin tamarin-prover \
    && fetch "https://github.com/maude-lang/Maude/releases/download/Maude${MAUDE_VERSION}/Maude-${MAUDE_VERSION}-linux-x86_64.zip" "${MAUDE_SHA256}" maude.zip \
    && mkdir -p /opt/maude && unzip -q maude.zip -d /opt/maude \
    && chmod +x /opt/maude/maude && ln -s /opt/maude/maude /usr/local/bin/maude \
    && fetch "https://bblanche.gitlabpages.inria.fr/proverif/proverif${PROVERIF_VERSION}.tar.gz" "${PROVERIF_SHA256}" proverif.tgz \
        "https://opam.ocaml.org/cache/sha256/${PROVERIF_SHA256:0:2}/${PROVERIF_SHA256}" \
    && tar xzf proverif.tgz \
    && (cd "proverif${PROVERIF_VERSION}" && ./build -nointeract) \
    && install -m 0755 "proverif${PROVERIF_VERSION}/proverif" /usr/local/bin/proverif \
    && mkdir -p /opt/tla \
    && fetch "https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar" "${TLA_SHA256}" /opt/tla/tla2tools.jar \
    && printf '%s\n' '#!/bin/sh' 'exec java ${TLC_JAVA_OPTS:--Xmx8g -XX:+UseParallelGC} -cp /opt/tla/tla2tools.jar tlc2.TLC "$@"' > /usr/local/bin/tlc \
    && chmod +x /usr/local/bin/tlc \
    && fetch "https://github.com/apalache-mc/apalache/releases/download/v${APALACHE_VERSION}/apalache-${APALACHE_VERSION}.tgz" "${APALACHE_SHA256}" apalache.tgz \
    && tar xzf apalache.tgz -C /opt && ln -s "/opt/apalache-${APALACHE_VERSION}/bin/apalache-mc" /usr/local/bin/apalache-mc \
    && fetch "https://github.com/ticktac-project/tchecker/releases/download/v${TCHECKER_VERSION}/tchecker-Linux_x86_64-${TCHECKER_VERSION}.tar.gz" "${TCHECKER_SHA256}" tchecker.tgz \
    && tar xzf tchecker.tgz -C /opt \
    && ln -s "/opt/tchecker-${TCHECKER_VERSION}/bin/"* /usr/local/bin/ \
    && fetch "https://github.com/model-checking/kani/releases/download/kani-${KANI_VERSION}/kani-${KANI_VERSION}-x86_64-unknown-linux-gnu.tar.gz" "${KANI_SHA256}" /opt/kani-bundle.tar.gz \
    && rm -rf /tmp/tools/*

# Node for web/ and apps/orion, same archive and checksum as the build image.
RUN fetch "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" "${NODE_SHA256}" /tmp/node.tar.xz \
    && mkdir -p /usr/local/node \
    && tar -xJf /tmp/node.tar.xz -C /usr/local/node --strip-components=1 \
    && rm /tmp/node.tar.xz
ENV PATH=/usr/local/node/bin:$PATH

COPY --chmod=0755 verify-tools /usr/local/bin/verify-tools

USER vscode
ENV PATH=/home/vscode/.cargo/bin:/home/vscode/.local/bin:$PATH \
    CARGO_BUILD_JOBS=2
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal \
        --default-toolchain "${RUST_VERSION}" --component clippy,rustfmt \
    && cargo install --locked kani-verifier --version "${KANI_VERSION}" \
    && cargo kani setup --use-local-bundle /opt/kani-bundle.tar.gz \
    && cargo install --locked cargo-audit --version "${CARGO_AUDIT_VERSION}" \
    && rustup toolchain install nightly --profile minimal \
    && cargo +nightly install --locked cargo-fuzz --version "${CARGO_FUZZ_VERSION}" \
    && rm -rf /home/vscode/.cargo/registry
RUN curl -fsSL https://claude.ai/install.sh | bash \
    && mkdir -p /home/vscode/.claude /home/vscode/.cache/helios-formal /home/vscode/.cache/helios-target

WORKDIR /workspaces
