#!/usr/bin/env python3
"""Check tracked publication data without printing any matched text."""

import argparse
import ast
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXCEPTIONS = ROOT / ".github/public-data-exceptions.json"
PERSONAL_FILE = re.compile(
    r"(?:^|/)(?:\.mcp(?:\.local)?\.json|settings\.local\.json|operator\.env|network\.local\.toml|"
    r"\.env(?:\.(?!example$)[^/]+)?|\.envrc(?:\.local)?|id_(?:rsa|ed25519|ecdsa)|[^/]+\.(?:pfx|p12|ppk|pk8|key|"
    r"orion|orionprofile|recovery|escrow)|[^/]+-(?:key|private)\.(?:bin|der))$",
    re.IGNORECASE,
)
HOME = re.compile(r"(?:/home/|/Users/|[A-Za-z]:[\\/]+Users[\\/]+)([A-Za-z][\w.-]*)")
EMAIL = re.compile(r"[\w.%+-]+@([\w.-]+\.[A-Za-z]{2,})\b")
TAILNET = re.compile(r"\b[\w-]+(?:\.[\w-]+)+\.ts\.net\b", re.IGNORECASE)
MESHNET = re.compile(r"\b[\w-]+\.meshnet\.nordvpn\.com\b", re.IGNORECASE)
SSH = re.compile(
    r"\b(?:[\w.-]+)@((?:[\w-]+\.)+[\w-]+|(?:\d{1,3}\.){3}\d{1,3})\b"
)
SSH_DEFAULT = re.compile(r"\$\{HELIOS_CIBLE:-([^}$][^}]*)\}")
V4 = re.compile(r"(?: (?<![\w.]) | (?<=\\[nrt]) )(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", re.VERBOSE)
V6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE)
OVERLAY_V6 = re.compile(r"\bfd7a:115c:a1e0:[0-9a-f:]*[0-9a-f]\b", re.IGNORECASE)
MAC = re.compile(r"(?<![\w:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![\w:])", re.IGNORECASE)
MACHINE_ID = re.compile(
    r"""\b(?:machine[-_ ]?id|hardware[-_ ]?id|device[-_ ]?serial)\s*[:=]\s*['"]?[\da-f-]{12,}\b""",
    re.IGNORECASE,
)
WIREGUARD_KEY = re.compile(
    r"""\b(?:wg_private_key|private_key|privatekey|preshared_key|presharedkey|static_psk|psk)"""
    r"""["']?\s*[:=]\s*["']?([A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])""",
    re.IGNORECASE,
)
SEMANTIC_ENDPOINT = re.compile(
    r"\b(?:endpoint|peer_cidrs|ssh_target|host|gateway|tailscale|meshnet|nordlynx)\b"
    r"|(?:ssh|scp|rsync|https?)[: ]",
    re.IGNORECASE,
)
RESERVED = ("example.com", "example.net", "example.org", "example", "test", "invalid", "localhost")
DOCUMENTATION_IPV4 = tuple(map(ipaddress.IPv4Network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    # The canonical tunnel network is a product contract. Additional CGNAT
    # hosts used in fixtures are kept in explicit fictional subnets.
    "100.64.0.0/22", "100.64.42.0/24", "100.113.254.0/24",
)))
CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
GLOBAL_UNICAST_V6 = ipaddress.IPv6Network("2000::/3")
# Public DNS service addresses used by the product or its DNS fixtures.
PUBLIC_RESOLVERS = {
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    "86.54.11.100", "86.54.11.200", "100.100.100.100",
}
WORKFLOW_ACTION = re.compile(r"""^\s*(?:-\s+)?uses:\s*['"]?([^\s'"#]+)""")
WORKFLOW_RUNNER = re.compile(r"^\s*runs-on:\s*([^#]*)")
GITLEAKS_RULESET = "[extend]\nuseDefault = true\n"


def domain_is_example(host):
    host = host.lower()
    return any(host == suffix or host.endswith("." + suffix) for suffix in RESERVED)


def ipv4_findings(path, line):
    for match in V4.finditer(line):
        try:
            address = ipaddress.IPv4Address(match[0])
        except ValueError:
            continue
        if any(address in network for network in DOCUMENTATION_IPV4):
            continue
        if match[0] in PUBLIC_RESOLVERS or address.is_loopback or address.is_unspecified or address.is_multicast:
            continue
        if address.is_global:
            yield "public-ipv4"
        elif address in CGNAT:
            yield "overlay-ipv4"
        elif path.startswith(("config/", "deploy/", "docs/", "scripts/")) and SEMANTIC_ENDPOINT.search(line):
            yield "private-endpoint-ipv4"


def line_findings(path, line):
    for home in HOME.finditer(line):
        if home[1].lower() not in ("operator", "user", "runner", "example"):
            yield "personal-home"
    for match in EMAIL.finditer(line):
        host = match[1].lower()
        attributed = match[0].lower() == "noreply@anthropic.com" or host == "users.noreply.github.com"
        public_git = match[0].lower() == "git@github.com"
        if not (domain_is_example(host) or attributed or public_git):
            yield "unreviewed-email-or-ssh"
    for match in SSH.finditer(line):
        host = match[1]
        if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host, re.IGNORECASE):
            # Also matched by the email/SSH rule.
            continue
        if V4.fullmatch(host):
            try:
                address = ipaddress.IPv4Address(host)
            except ValueError:
                continue
            if not any(address in network for network in DOCUMENTATION_IPV4):
                yield "literal-ssh-address"
    if SSH_DEFAULT.search(line):
        yield "hardcoded-deployment-target"
    for pattern, category in (
        (TAILNET, "tailnet-dns"), (MESHNET, "meshnet-dns"),
        (OVERLAY_V6, "tailnet-ipv6"), (MAC, "hardware-address"),
        (MACHINE_ID, "hardware-identifier"), (WIREGUARD_KEY, "wireguard-secret"),
    ):
        if pattern.search(line):
            yield category
    yield from ipv4_findings(path, line)
    for match in V6.finditer(line):
        try:
            address = ipaddress.IPv6Address(match[0])
        except ValueError:
            continue
        if address != GLOBAL_UNICAST_V6.network_address and address in GLOBAL_UNICAST_V6 and address.is_global:
            yield "public-ipv6"
    if path.startswith(".github/workflows/"):
        action = WORKFLOW_ACTION.match(line)
        if action and not action[1].startswith("./") and not re.fullmatch(r".+@[0-9a-f]{40}", action[1]):
            yield "unpinned-github-action"
        runner = WORKFLOW_RUNNER.match(line)
        if runner and not re.fullmatch(r" *(?:ubuntu|windows|macos)-[a-zA-Z0-9.-]+ *", runner[1]):
            yield "nonstandard-public-runner"
        if re.fullmatch(r"\s*(?:pull_request_target|workflow_run):.*", line):
            yield "privileged-public-trigger"


def fingerprint(line):
    return hashlib.sha256(line.strip().encode("utf-8")).hexdigest()


def read_source(path):
    item = ROOT / path
    if item.is_symlink() or not item.is_file():
        return None
    content = item.read_bytes()
    if b"\0" in content:
        return None
    return content.decode("utf-8", errors="replace")


def source_paths():
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
    ).split(b"\0")
    return sorted({os.fsdecode(path) for path in paths if path})


def source_findings():
    for path in source_paths():
        item = ROOT / path
        if not item.is_file() and not item.is_symlink():
            continue
        if PERSONAL_FILE.search(path):
            yield ("private-file", path, 0, "")
            continue
        source = os.readlink(item) if item.is_symlink() else read_source(path)
        if source is not None:
            for number, line in enumerate(source.splitlines(), 1):
                for rule in sorted(set(line_findings(path, line))):
                    yield (rule, path, number, fingerprint(line))


def history_findings(revision):
    command = [
        "git", "-c", "core.quotePath=false", "log", "--format=", "--diff-merges=first-parent",
        "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "-p", "-U0", revision + "..HEAD",
    ]
    name = None
    number = 0
    in_hunk = False
    changes = subprocess.check_output(command, cwd=ROOT, text=True, errors="replace")
    for line in changes.splitlines():
        if line.startswith("diff --git "):
            name = None
            in_hunk = False
        elif not in_hunk and line.startswith("+++ "):
            path = line[4:]
            if path.startswith('"'):
                path = ast.literal_eval(path)
            name = path.removeprefix("b/") if path.startswith("b/") else None
        elif line.startswith("@@") and name:
            hunk = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if hunk:
                number = int(hunk[1])
                in_hunk = True
        elif in_hunk and line.startswith("+"):
            for rule in sorted(set(line_findings(name, line[1:]))):
                yield (rule, name, number, fingerprint(line[1:]))
            number += 1
        elif in_hunk and line.startswith(" "):
            number += 1
    names = subprocess.check_output(
        ["git", "log", "--format=", "--diff-merges=first-parent", "--diff-filter=A",
         "--no-renames", "--name-only", "-z", revision + "..HEAD"], cwd=ROOT,
    ).split(b"\0")
    for path in names:
        name = os.fsdecode(path)
        if PERSONAL_FILE.search(name):
            yield ("private-file", name, 0, "")


def leak_findings(scanner, revision):
    with tempfile.TemporaryDirectory(prefix="helios-secret-scan-") as directory:
        temp = Path(directory)
        snapshot = temp / "source"
        snapshot.mkdir()
        for name in source_paths():
            path = ROOT / name
            if PERSONAL_FILE.search(name) or path.is_symlink() or not path.is_file():
                continue
            target = snapshot / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        scans = [("dir", snapshot)]
        if revision is not None:
            scans.append(("git", f"--log-opts={revision}..HEAD", "."))
        config = temp / "defaults.toml"
        config.write_text(GITLEAKS_RULESET)
        ignore = temp / "ignore"
        ignore.mkdir()
        report = temp / "redacted.json"
        for scan in scans:
            report.unlink(missing_ok=True)
            result = subprocess.run(
                [scanner, *scan, "--no-banner", "--redact=100", "--max-decode-depth=2",
                 "--max-archive-depth=2", "--report-format=json", f"--report-path={report}",
                 f"--config={config}", f"--gitleaks-ignore-path={ignore}", "--ignore-gitleaks-allow"],
                cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if result.returncode not in (0, 1) or not report.is_file():
                raise RuntimeError(f"Gitleaks {scan[0]} failed with status {result.returncode}")
            for item in json.loads(report.read_bytes()):
                path = Path(item["File"])
                name = path.relative_to(snapshot).as_posix() if path.is_relative_to(snapshot) else path.as_posix()
                number = item["StartLine"]
                if item.get("Commit"):
                    data = subprocess.run(
                        ["git", "show", f"{item['Commit']}:{name}"], cwd=ROOT,
                        capture_output=True, check=False,
                    )
                    source = data.stdout.decode("utf-8", errors="replace") if not data.returncode else None
                else:
                    source = read_source(name)
                lines = source.splitlines() if source is not None else []
                digest = fingerprint(lines[number - 1]) if 0 < number <= len(lines) else ""
                yield ("gitleaks:" + item["RuleID"], name, number, digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gitleaks", help="Path to the verified Gitleaks executable")
    parser.add_argument("--base", help="Additionally scan commits from this base to HEAD")
    args = parser.parse_args()
    revision = None
    if args.base:
        if not re.fullmatch(r"[a-f0-9]{40}", args.base):
            parser.error("--base requires a full commit SHA")
        revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", args.base + "^{commit}"], cwd=ROOT, text=True,
        ).strip()
    exceptions = {
        (entry["rule"], entry["path"], entry["line_sha256"])
        for entry in json.loads(EXCEPTIONS.read_bytes())
    }
    findings = list(source_findings())
    if revision:
        findings.extend(history_findings(revision))
    if args.gitleaks:
        findings.extend(leak_findings(args.gitleaks, revision))
    remaining = {(rule, path, line) for rule, path, line, digest in findings
                 if not digest or (rule, path, digest) not in exceptions}
    for rule, path, line in sorted(remaining):
        print(f"{path!r}:{line}: {rule}")
    print(f"Publication audit: {len(remaining)} unreviewed finding(s).")
    return int(bool(remaining))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Keep process exceptions from echoing arguments supplied by the repository.
        print(f"Publication audit could not complete ({type(error).__name__}).", file=sys.stderr)
        sys.exit(2)
