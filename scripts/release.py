#!/usr/bin/env python3
"""Build the Helios and Orion releases on this workstation, then publish them on GitHub.

`build` compiles, signs and gathers the artifacts under target/releases/<tag>.
`publish` uploads that directory as is: nothing is rebuilt or signed in between,
and no private key leaves the workstation (ADR-004 §7).

Tags are `helios-v*` and `orion-v*`: a bare `v*` tag starts the CI bundle build.
"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import version  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PRODUCTS = ("helios", "orion")
TITLES = {"helios": "Helios", "orion": "Orion"}
GATEWAY_TARGET = "x86_64-unknown-linux-gnu"
GATEWAY_FEATURES = "embed-ui,netlink,tpm,wireguard"
DEFAULT_EPOCH = Path.home() / ".helios" / "publisher-epoch-1"
RECORD = "build.json"
SUMS = "SHA256SUMS"
POWERSHELL = ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]


class ReleaseError(Exception):
    """A refusal to show the operator, without a stack trace."""


def run(*command, cwd=None):
    subprocess.run([str(part) for part in command], cwd=cwd or ROOT, check=True)


def capture(*command, cwd=None):
    return subprocess.run(
        [str(part) for part in command], cwd=cwd or ROOT, check=True, capture_output=True, text=True,
    ).stdout.strip()


def tag_of(product, number):
    return f"{product}-v{number}"


def directory_of(tag):
    return ROOT / "target" / "releases" / tag


def product_versions():
    metadata = json.loads(capture("cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"))
    errors = version.consistency_errors(metadata["workspace_root"], metadata)
    if errors:
        raise ReleaseError("\n".join(errors))
    packages = version.packages_of(metadata)
    return {product: version.product_number(packages, product) for product in PRODUCTS}


def committed_head():
    """A release names a commit: what it contains must be exactly that commit."""
    if capture("git", "status", "--porcelain"):
        raise ReleaseError("l'arbre de travail porte des changements non commités : une release part d'un commit")
    return capture("git", "rev-parse", "HEAD")


def digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def record_build(directory, product, number, commit, channel, assets):
    """Freezes what `build` produced: `publish` uploads these files and no other."""
    digests = {name: digest(directory / name) for name in sorted(assets)}
    (directory / SUMS).write_text("".join(f"{value}  {name}\n" for name, value in digests.items()))
    digests[SUMS] = digest(directory / SUMS)
    record = {"product": product, "version": number, "commit": commit, "channel": channel, "files": digests}
    (directory / RECORD).write_text(json.dumps(record, indent=2) + "\n")


def load_build(directory, product, number):
    """The recorded build, once its files are proven unchanged."""
    try:
        record = json.loads((directory / RECORD).read_text())
    except FileNotFoundError as error:
        raise ReleaseError(
            f"{TITLES[product]} {number} n'est pas construit ici : lancer scripts/release.py build {product}"
        ) from error
    if (record["product"], record["version"]) != (product, number):
        raise ReleaseError(f"{directory} contient {record['product']} {record['version']}, pas {product} {number}")
    for name, expected in record["files"].items():
        path = directory / name
        if not path.is_file() or digest(path) != expected:
            raise ReleaseError(f"{path} manque ou a changé depuis le build : reconstruire avant de publier")
    return record


def publisher_epoch(directory):
    for name in ("ed25519-private.pk8", "ml-dsa-65-private.bin", "publisher-keyring.json"):
        if not (directory / name).is_file():
            raise ReleaseError(f"époque éditeur incomplète : {directory / name} est introuvable")
    epochs = [entry["key_epoch"] for entry in json.loads((directory / "publisher-keyring.json").read_text())]
    return max(epochs)


def build_helios(directory, number, commit, options):
    epoch = options.epoch_dir
    key_epoch = publisher_epoch(epoch)
    if subprocess.run(["docker", "info"], capture_output=True, check=False).returncode != 0:
        raise ReleaseError(
            "Docker ne répond pas à ce compte : le bundle publié se construit dans le conteneur épinglé (ADR-004)"
        )
    if subprocess.run(["docker", "buildx", "version"], capture_output=True, check=False).returncode != 0:
        raise ReleaseError("Docker Buildx absent : sudo apt-get install docker-buildx (ou docker-buildx-plugin)")
    keyring = epoch / "publisher-keyring.json"
    cargo = ["env", f"HELIOS_PUBLISHER_KEYRING_PATH={keyring}", ROOT / "scripts" / "wsl-cargo"]
    name = f"helios-{number}-{GATEWAY_TARGET}"
    staging = directory / name
    signing = [
        "--key-epoch", key_epoch,
        "--release-sequence", options.sequence,
        "--channel", options.channel,
        "--version", number,
        "--git-commit", commit[:16],
        "--target", GATEWAY_TARGET,
        "--ed25519-private-key", epoch / "ed25519-private.pk8",
        "--ml-dsa-65-private-key", epoch / "ml-dsa-65-private.bin",
        "--keyring", keyring,
    ]
    publisher = [*cargo, "run", "--quiet", "--locked", "-p", "helios-publisher", "--"]

    run(*cargo, "xtask", "bundle", "--target", GATEWAY_TARGET, "--output", staging)
    # The same daemon, offered alone for `helios app-update`: ADR-003 §4 wants
    # one sequence for both signatures of a release.
    shutil.copy2(staging / "heliosd", directory / "heliosd")
    run(
        *publisher, "binary-release", *signing, "--features", GATEWAY_FEATURES,
        "--binary", directory / "heliosd", "--output", directory / "heliosd.release.json",
    )
    run(*publisher, "bundle", "--dir", staging, *signing)
    archive = f"{name}.tar.gz"
    run(*cargo, "xtask", "pack", "--dir", staging, "--output", directory / archive)
    shutil.rmtree(staging)
    return [archive, "heliosd", "heliosd.release.json"]


def windows_workspace():
    """A build directory on the Windows disk: MSVC and WiX cannot work from a WSL path."""
    if shutil.which("powershell.exe") is None:
        raise ReleaseError("powershell.exe est introuvable : le MSI d'Orion se construit sous Windows, depuis WSL")
    local = capture(*POWERSHELL, "-Command", "[Environment]::GetFolderPath('LocalApplicationData')", cwd="/mnt/c")
    return Path(capture("wslpath", "-u", local)) / "helios-release"


def sync_checkout(checkout, commit):
    """Puts exactly `commit` in the Windows checkout; ignored build caches stay."""
    checkout.mkdir(parents=True, exist_ok=True)
    if not (checkout / ".git").exists():
        run("git", "init", "--quiet", cwd=checkout)
    run("git", "fetch", "--quiet", "--depth", "1", "--no-tags", f"file://{ROOT}", "HEAD", cwd=checkout)
    if capture("git", "rev-parse", "FETCH_HEAD", cwd=checkout) != commit:
        raise ReleaseError("HEAD a changé pendant le build : relancer")
    run("git", "checkout", "--quiet", "--force", "--detach", "FETCH_HEAD", cwd=checkout)
    run("git", "clean", "-ffdq", cwd=checkout)


def build_orion(directory, number, commit, options):
    publisher_epoch(options.epoch_dir)
    workspace = windows_workspace()
    checkout = workspace / "src"
    sync_checkout(checkout, commit)
    keyring = workspace / "publisher-keyring.json"
    shutil.copyfile(options.epoch_dir / "publisher-keyring.json", keyring)
    script = checkout / "scripts" / "release-orion.ps1"
    run(
        *POWERSHELL, "-File", capture("wslpath", "-w", script),
        "-Keyring", capture("wslpath", "-w", keyring), cwd=workspace,
    )
    installers = list((checkout / "target" / "release" / "bundle" / "msi").glob("*.msi"))
    if len(installers) != 1 or f"_{number}_" not in installers[0].name:
        raise ReleaseError(f"un seul MSI {number} attendu, trouvé : {[path.name for path in installers]}")
    shutil.copyfile(installers[0], directory / installers[0].name)
    return [installers[0].name]


BUILDERS = {"helios": build_helios, "orion": build_orion}


def build(products, options):
    commit = committed_head()
    versions = product_versions()
    for product in products:
        number = versions[product]
        directory = directory_of(tag_of(product, number))
        print(f"==> {TITLES[product]} {number} ({commit[:16]})", flush=True)
        # An earlier build of the same version is replaced whole: a leftover
        # record must never describe files of another run.
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir(parents=True)
        assets = BUILDERS[product](directory, number, commit, options)
        record_build(directory, product, number, commit, options.channel, assets)
        print(f"==> Prêt : {directory}\n    Publier : scripts/release.py publish {product}", flush=True)


def notes(record):
    lines = [f"Révision `{record['commit']}`, canal {record['channel']}.", ""]
    if record["product"] == "orion":
        lines += [
            "Installateur Windows x64 signé Authenticode par l'autorité interne Helios. La racine",
            "`orion-root-ca.cer` se provisionne sur le poste avant la première installation.",
        ]
    else:
        lines += [
            "- `helios-*.tar.gz` : bundle d'installation signé, pour `helios-installer`.",
            "- `heliosd` et `heliosd.release.json` : mise à jour applicative signée, pour `helios app-update`.",
        ]
    lines += ["", "```text"]
    lines += [f"{value}  {name}" for name, value in record["files"].items() if name != SUMS]
    return "\n".join([*lines, "```", ""])


def publish(products, draft):
    versions = product_versions()
    run("git", "fetch", "--quiet", "origin", "main")
    # Every product is checked before the first one is uploaded.
    pending = []
    for product in products:
        tag = tag_of(product, versions[product])
        directory = directory_of(tag)
        record = load_build(directory, product, versions[product])
        ancestor = ["git", "merge-base", "--is-ancestor", record["commit"], "origin/main"]
        if subprocess.run(ancestor, cwd=ROOT, check=False).returncode != 0:
            raise ReleaseError(f"{tag} vient de {record['commit'][:16]}, absent de origin/main : pousser main d'abord")
        if capture("git", "ls-remote", "--tags", "origin", f"refs/tags/{tag}"):
            raise ReleaseError(f"{tag} existe déjà sur GitHub : une release publiée ne se remplace pas")
        pending.append((tag, directory, record))
    for tag, directory, record in pending:
        command = [
            "gh", "release", "create", tag, *(directory / name for name in record["files"]),
            "--target", record["commit"],
            "--title", f"{TITLES[record['product']]} {record['version']}",
            "--notes", notes(record),
        ]
        if record["channel"] == "testing":
            command.append("--prerelease")
        if draft:
            command.append("--draft")
        run(*command)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    building = commands.add_parser("build", help="Construit et signe les artefacts sur ce poste")
    building.add_argument("--channel", choices=("testing", "production"), default="production")
    building.add_argument("--sequence", type=int, default=int(time.time()), help="Défaut : heure Unix")
    building.add_argument("--epoch-dir", type=Path, default=DEFAULT_EPOCH, help="Époque éditeur, hors du dépôt")
    publishing = commands.add_parser("publish", help="Publie sur GitHub les artefacts déjà construits")
    publishing.add_argument("--draft", action="store_true", help="Laisse la release en brouillon")
    for command in (building, publishing):
        command.add_argument("products", nargs="*", metavar="{helios,orion}", help="Défaut : les deux")
    args = parser.parse_args()
    unknown = set(args.products) - set(PRODUCTS)
    if unknown:
        parser.error(f"produit inconnu : {', '.join(sorted(unknown))}")
    products = [product for product in PRODUCTS if product in (args.products or PRODUCTS)]

    try:
        if args.command == "build":
            build(products, args)
        else:
            publish(products, args.draft)
    except ReleaseError as error:
        print(error, file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as error:
        print(f"{error.stderr or ''}échec (code {error.returncode}) : {error.cmd[0]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
