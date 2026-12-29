#!/usr/bin/env bash
# Audit campaign of a Helios gateway. Run on the gateway, as root.
# Reads the system and writes reports; it never remediates anything.
#
#   sudo bash gateway-audit.sh --install        add the missing audit packages
#   sudo bash gateway-audit.sh                  run the campaign
#     --aide-baseline   (re)create the AIDE reference database at the end
#     --aide-check      compare the disk with that database at the end
#     --syscalls        count heliosd system calls for 60 s (strace -c)
#
# Reports describe the whole host: keep them private, never commit them.
set -uo pipefail

GRYPE_VERSION=0.124.0
GRYPE_SHA256=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
SYFT_VERSION=1.58.0
SYFT_SHA256=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
DOCKER_BENCH_COMMIT=ba0b402ea56aafbb9a56f09cc13ee629160c58b6 # v1.6.1

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }

install_packages=0 aide_baseline=0 aide_check=0 syscalls=0
for arg in "$@"; do
    case $arg in
        --install) install_packages=1 ;;
        --aide-baseline) aide_baseline=1 ;;
        --aide-check) aide_check=1 ;;
        --syscalls) syscalls=1 ;;
        *) echo "Unknown option: $arg" >&2; exit 2 ;;
    esac
done

if [ "$install_packages" -eq 1 ]; then
    # List mode: needrestart must not restart a service behind our back.
    NEEDRESTART_MODE=l DEBIAN_FRONTEND=noninteractive \
        apt-get install -y --no-install-recommends --no-upgrade \
        debsums needrestart aide aide-common rkhunter chkrootkit \
        openscap-scanner ssg-base ssg-debderived lsof strace libcap2-bin
    exit $?
fi

out=$(mktemp -d /var/tmp/helios-audit.XXXXXX)
work=$(mktemp -d /var/tmp/helios-audit-tools.XXXXXX)
trap 'rm -rf "$work"' EXIT
. /etc/os-release

# step NAME COMMAND...: never stops the campaign, records every exit status.
step() {
    local name=$1 rc
    shift
    echo "== $(date +%T) $name"
    if ! command -v "$1" >/dev/null 2>&1 && ! declare -F "$1" >/dev/null; then
        printf '%s\tSKIPPED (%s absent)\n' "$name" "$1" >>"$out/summary.tsv"
        return 0
    fi
    "$@" >"$out/$name.txt" 2>&1
    rc=$?
    printf '%s\texit %s\n' "$name" "$rc" >>"$out/summary.tsv"
}

skip() { printf '%s\tSKIPPED (%s)\n' "$1" "$2" >>"$out/summary.tsv"; }

# fetch URL SHA256 NAME: a release archive is unpacked only if it matches.
fetch() {
    curl -fsSL --proto '=https' -o "$work/$3.tar.gz" "$1" &&
        echo "$2  $work/$3.tar.gz" | sha256sum -c --quiet &&
        tar -xzf "$work/$3.tar.gz" -C "$work" "$3"
}

docker_bench() {
    git init -q "$work/bench" &&
        git -C "$work/bench" fetch -q --depth 1 \
            https://github.com/docker/docker-bench-security.git "$DOCKER_BENCH_COMMIT" &&
        git -C "$work/bench" checkout -q FETCH_HEAD &&
        [ "$(git -C "$work/bench" rev-parse HEAD)" = "$DOCKER_BENCH_COMMIT" ] &&
        (cd "$work/bench" && bash docker-bench-security.sh -b -l "$work/bench.log")
}

process_capabilities() {
    local pid
    for pid in $(ps -eo pid= | tr -d ' '); do getpcaps "$pid" 2>/dev/null; done
}

timer_states() { systemctl list-timers --all --no-pager; }

heliosd_syscalls() {
    # -c keeps only call names and counts: no argument, so no secret, is recorded.
    timeout -s INT 60 strace -f -c -p "$(systemctl show -p MainPID --value heliosd.service)"
    [ $? -eq 124 ]
}

# --- host ------------------------------------------------------------------
step lynis lynis audit system --quick --no-colors
cp /var/log/lynis-report.dat "$out/" 2>/dev/null
step trivy-host trivy rootfs --scanners vuln --pkg-types os --quiet \
    --cache-dir "$work/trivy" --skip-dirs /proc --skip-dirs /sys --skip-dirs /home \
    --skip-dirs /var/lib/docker --skip-dirs /snap --format json --output "$out/trivy-host.json" /
step debsums debsums --silent
step needrestart needrestart -b -r l
step rkhunter rkhunter --check --sk --rwo
step chkrootkit chkrootkit -q

# --- OpenSCAP ----------------------------------------------------------------
oval="com.ubuntu.${VERSION_CODENAME}.usn.oval.xml"
if curl -fsSL --proto '=https' -o "$work/$oval.bz2" \
    "https://security-metadata.canonical.com/oval/$oval.bz2" && bunzip2 "$work/$oval.bz2"; then
    step openscap-cve oscap oval eval --report "$out/oval.html" "$work/$oval"
else
    skip openscap-cve "OVAL download failed"
fi
ds="/usr/share/xml/scap/ssg/content/ssg-${ID}${VERSION_ID//./}-ds.xml"
if [ -f "$ds" ]; then
    step openscap-cis oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_level1_server \
        --report "$out/cis.html" "$ds"
else
    skip openscap-cis "no SCAP content for $ID $VERSION_ID"
fi

# --- services and kernel -----------------------------------------------------
step systemd-security systemd-analyze security --no-pager
step services systemctl list-units --type=service --state=running --no-pager
step failed-units systemctl --failed --no-pager
step unit-files systemctl list-unit-files --state=enabled --no-pager
step timers timer_states
step sysctl sysctl -a
step file-capabilities getcap -r /usr /opt
step process-capabilities process_capabilities
step apparmor aa-status
step open-files lsof -nP -i
step journal-warnings journalctl -p warning --since -24h --no-pager
step audit-status auditctl -s
step audit-rules auditctl -l
step audit-summary aureport --summary -i
if [ "$syscalls" -eq 1 ]; then
    step heliosd-syscalls heliosd_syscalls
fi

# --- network and cryptography ------------------------------------------------
step sockets ss -tulpn
step nftables nft list ruleset
# Plain `wg show` hides private and preshared keys. Never use `wg show ... dump`.
step wireguard env -u WG_HIDE_KEYS wg show
step addresses ip -br address
step routes ip route show table all
step rules ip rule
step sshd sshd -T

# --- containers ----------------------------------------------------------------
if command -v docker >/dev/null; then
    step containers docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'
    step docker-bench docker_bench
    have_grype=0 have_syft=0
    base=https://github.com/anchore
    fetch "$base/grype/releases/download/v$GRYPE_VERSION/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
        "$GRYPE_SHA256" grype && have_grype=1 || skip grype "download or checksum failed"
    fetch "$base/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
        "$SYFT_SHA256" syft && have_syft=1 || skip syft "download or checksum failed"
    while read -r image; do
        name=$(printf '%s' "$image" | tr -c 'A-Za-z0-9._-' _)
        step "trivy-image-$name" trivy image --cache-dir "$work/trivy" --scanners vuln --quiet \
            --format json --output "$out/trivy-image-$name.json" "$image"
        [ "$have_syft" -eq 0 ] || step "sbom-$name" env SYFT_CACHE_DIR="$work/syft" \
            "$work/syft" scan "docker:$image" -q -o "cyclonedx-json=$out/sbom-$name.json"
        [ "$have_grype" -eq 0 ] || step "grype-$name" env GRYPE_DB_CACHE_DIR="$work/grype-db" \
            "$work/grype" "docker:$image" -q
    done < <(docker ps --format '{{.Image}}' | sort -u)
fi

# --- file integrity ----------------------------------------------------------
# Last on purpose: AIDE hashes the whole disk on one core and prints nothing
# for a long time, so it must not delay the other reports.
# Opt-in: on a gateway with a desktop, one pass took 55 minutes.
if [ "$aide_baseline" -eq 1 ]; then
    step aide-baseline aideinit -y -f
elif [ "$aide_check" -eq 1 ]; then
    step aide aide --check --config /etc/aide/aide.conf
else
    skip aide "not requested: --aide-baseline or --aide-check"
fi

chmod -R go-rwx "$out"
[ -z "${SUDO_USER:-}" ] || chown -R "$SUDO_USER": "$out"
echo
column -t -s $'\t' "$out/summary.tsv"
echo "Reports in $out"
