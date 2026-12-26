"""Select local and CI checks from changed paths and reverse workspace dependencies."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

WINDOWS_PACKAGES = {
    "aether-fido", "orion-core", "orion",
}


def plan(metadata, paths, full=False, *, direct=False, assets=()):
    full = full or any(path in {
        ".github/workflows/regression.yml", "scripts/ci-plan.py", "scripts/tests/test_ci_plan.py",
    } for path in paths)
    root = Path(metadata["workspace_root"])
    packages = {package["name"]: package for package in metadata["packages"]}
    directories = {
        name: Path(package["manifest_path"]).parent for name, package in packages.items()
    }
    # Cargo package names become CLI arguments, never shell fragments.
    if any(not re.fullmatch(r"[A-Za-z0-9_-]+", name) for name in packages):
        raise ValueError("Unsupported Cargo package name")
    all_rust = full or any(
        path in {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "rust-toolchain"}
        or path.startswith((".cargo/", "vendor/"))
        for path in paths
    )
    affected = set(packages) if all_rust else {
        name for name, directory in directories.items()
        if any((root / path).is_relative_to(directory) for path in paths)
    }
    # Include optional, build, dev and target-specific path dependencies.
    # A dependent's integration tests can break even when its files did not change.
    affected.update(assets)
    while not direct:
        dependents = {
            name for name, package in packages.items()
            if any(
                dependency.get("path") and Path(dependency["path"]) == directories[changed]
                for dependency in package["dependencies"] for changed in affected
            )
        }
        if dependents <= affected:
            break
        affected |= dependents

    linux = affected - {"orion"}
    windows = affected & WINDOWS_PACKAGES
    if any(path.startswith("scripts/") and path.endswith(".ps1") for path in paths):
        windows |= WINDOWS_PACKAGES & packages.keys()
    # Native identity, route and PSK tests live in the portable core, rather
    # than the Tauri shell. Exercise them whenever the Windows client is built.
    if "orion" in windows and "orion-core" in packages:
        windows.add("orion-core")
    return {
        "linux": " ".join(f"-p {name}" for name in sorted(linux)),
        "windows": " ".join(f"-p {name}" for name in sorted(windows)),
        "aether": "aether" in affected,
        "embed_web": bool(linux & {"helios-api", "heliosd"}),
        "web": full or any(path.startswith("web/") for path in paths),
        "orion_ui": full or any(
            path.startswith("apps/orion/") and not path.startswith("apps/orion/src-tauri/")
            for path in paths
        ),
        "audit": full or any(
            path in {
                "Cargo.lock",
                "fuzz/Cargo.lock",
                "deny.toml",
                "web/package-lock.json",
                "apps/orion/package-lock.json",
                "fuzz/frontend/package-lock.json",
            }
            for path in paths
        ),
        "checks": full or bool(affected) or any(path.startswith("scripts/") for path in paths),
    }


# Only reviewed, non-sensitive inputs can narrow a development run.
# UI test files are still watched by the frontend build scripts.
PRESENTATION = {
    "web/src/format.test.ts",
    "web/src/theme.ts", "web/src/theme.test.ts",
    "web/src/hooks/useSecondTick.ts", "web/src/hooks/useSecondTick.test.ts",
    "web/src/overview/ThroughputCard.tsx", "web/src/overview/ThroughputCard.test.tsx",
    "apps/orion/src/index.css", "apps/orion/src/theme.ts",
    "apps/orion/src/components/AboutDialog.test.tsx",
    "apps/orion/src/views/SpeedTestView.test.tsx",
}
RUST_INPUTS = {
    "crates/orion-core/src/speedtest/tests.rs": "orion-core",
    "crates/orion-core/src/speedtest/failure.rs": "orion-core",
}
MODES = ("fast", "impacted", "full", "extended")


def changed_paths(base, local):
    def git(*args):
        return subprocess.check_output(["git", *args])

    commit = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip()
    diff = ("diff", "--name-only", "--no-renames", "--ignore-submodules=none", "-z")
    changes = git(*diff, commit, "HEAD", "--")
    if local:
        # Keep staged changes even when the working tree undoes them.
        changes += git(*diff, "--cached", "HEAD", "--")
        changes += git(*diff, "--")
        changes += git("ls-files", "--others", "--exclude-standard", "-z")
    return sorted({os.fsdecode(name) for name in changes.split(b"\0") if name})


def select(metadata, paths, mode, fallback=None):
    root = Path(metadata["workspace_root"])
    packages = {p["name"]: Path(p["manifest_path"]).parent for p in metadata["packages"]}
    if mode in ("full", "extended") or fallback:
        return plan(metadata, [], full=True), mode if not fallback else "full", (
            fallback or "explicit campaign")
    assets = set()
    for path in paths:
        if path.endswith(".md") and (path.startswith("docs/") or "/" not in path):
            continue
        if path in PRESENTATION:
            if mode == "impacted":
                assets.add("helios-api" if path.startswith("web/") else "orion")
        else:
            owner = packages.get(RUST_INPUTS.get(path))
            if owner is None or not (root / path).is_relative_to(owner):
                return plan(metadata, [], full=True), "full", f"critical or unclassified input: {path}"
    if not assets <= packages.keys():
        return plan(metadata, [], full=True), "full", "missing asset consumer"
    selected = plan(metadata, paths, direct=mode == "fast", assets=assets)
    return selected, mode, "direct inputs" if mode == "fast" else "inputs, assets and reverse dependencies"


def ci_checks(metadata, paths, selected):
    """Keep CI complementary to mandatory local FULL for owned Rust sources.

    Called only for an impacted comparison with a known base. Build scripts,
    mixed changes and unknown ownership retain the conservative plan.
    """
    root = Path(metadata["workspace_root"])
    sources = [Path(p["manifest_path"]).parent / folder
               for p in metadata["packages"] for folder in ("src", "tests")]
    if paths and all(
        (path.endswith(".rs") and any((root / path).is_relative_to(src) for src in sources))
        or (path.startswith("docs/") and path.endswith(".md"))
        for path in paths
    ):
        return plan(metadata, paths)
    return selected


def local_targets(selected):
    packages = selected["linux"].split()[1::2]
    if "orion" in selected["windows"].split():
        packages.append("orion")
    apps = []
    if selected["web"] or selected["embed_web"]:
        apps.append("web")
    if selected["orion_ui"] or "orion" in packages:
        apps.append("apps/orion")
    return packages, apps


def explain(metadata, selected, mode, reason, paths, ci=None):
    full = mode in ("full", "extended")
    local, apps = local_targets(selected)
    ci = ci or selected
    windows = set(ci["windows"].split()[1::2])
    linux = set(ci["linux"].split()[1::2])
    decisions = {}
    for package in metadata["packages"]:
        name = package["name"]
        if full:
            why = reason
        elif name in local:
            if any(RUST_INPUTS.get(path) == name for path in paths):
                why = "direct input"
            elif (name == "helios-api" and selected["web"]) or (name == "orion" and selected["orion_ui"]):
                why = "embedded frontend"
            else:
                why = "reverse workspace dependency"
        elif name in windows:
            why = "Windows companion for Orion"
        else:
            why = "outside selected scope"
        decisions[name] = {
            "local": name in local, "ci_linux": name in linux,
            "ci_windows": name in windows,
            "reason": why,
        }
    return {
        "mode": mode, "reason": reason, "paths": paths, "packages": decisions,
        "checks": ci,
        "ci_policy": "Candidates only. Push excludes Linux Rust and frontend jobs.",
        "specialized": {
            "fuzz": "separate fuzz.yml workflow",
            "mutation and formal": "no local runner in this revision",
        },
        "local": {
            "guards, pins, engineering docs, planner tests": "always",
            "fmt workspace": bool(local),
            "clippy default + all, test all features": sorted(local),
            "aether isolated": "aether" in local, "heliosd simulator": "heliosd" in local,
            "npm ci, Vitest, build": apps,
            "audits, fuzz lock, dry-run, release, headless and integration scripts":
                reason if full else "excluded until FULL",
            "coverage": "selected" if mode == "extended" else "EXTENDED only",
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="Git revision to compare against")
    parser.add_argument("--mode", type=str.lower, choices=MODES)
    parser.add_argument("--explain", action="store_true", help="Print decisions without running tests")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--output", type=Path, help="GitHub Actions output (committed changes only)")
    action.add_argument("--run", action="store_true", help="Run the local plan")
    args = parser.parse_args()
    os.chdir(Path(__file__).resolve().parents[1])
    mode = args.mode or ("impacted" if args.base else "full")
    if args.output and mode in ("fast", "extended"):
        parser.error("CI requires impacted or full")
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--no-deps", "--format-version", "1", "--offline",
    ]))
    paths = []
    fallback = None
    if mode in ("fast", "impacted"):
        if not args.base:
            fallback = "no base"
        else:
            try:
                paths = changed_paths(args.base, not args.output)
            except (OSError, subprocess.CalledProcessError):
                fallback = "Git comparison unavailable"
    compare = mode == "impacted" and not fallback
    selected, mode, reason = select(metadata, paths, mode, fallback)
    ci = ci_checks(metadata, paths, selected) if compare else selected
    if args.output:
        with args.output.open("a") as output:
            for name, value in ci.items():
                value = str(value).lower() if isinstance(value, bool) else value
                output.write(f"{name}={value}\n")
    if args.explain or not args.run:
        print(json.dumps(explain(metadata, selected, mode, reason, paths, ci), indent=2), flush=True)
    else:
        print(f"==> {mode.upper()} {json.dumps(reason)}", flush=True)
    if not args.run or args.explain:
        return 0
    if mode in ("full", "extended"):
        status = subprocess.call(["bash", "scripts/regression.sh"])
        if status or mode == "full":
            return status
        print("Local coverage only. Fuzzing requires fuzz.yml. Mutation and formal runners unavailable.",
              flush=True)
        return subprocess.call(["bash", "scripts/coverage.sh"])
    packages, apps = local_targets(selected)
    flags = [arg for name in packages for arg in ("-p", name)]
    return subprocess.call(["bash", "scripts/check.sh", "--selected", *apps, "--", *flags])


if __name__ == "__main__":
    sys.exit(main())
