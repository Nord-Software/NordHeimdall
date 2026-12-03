"""Heimdall read-only maintenance prototype."""

import argparse
import json
import platform
import subprocess
from pathlib import Path

from release_manifest import verify_release
from staging import stage_release


VERSION = "0.4.0-dev"

SPACES = {
    "user": "/UserSpace",
    "application": "/ApplicationSpace",
    "kernel": "/KernelSpace",
}

# Transitional package identities, not permanent Nord identities.
TRACKED_PACKAGES = {
    "cutefish-compositor",
    "cutefish-core",
    "cutefish-dm",
    "cutefish-framework",
    "cutefish-toolkit",
    "cutefish-settings",
    "cutefish-filemanager",
    "cutefish-terminal",
    "cutefish-app-center",
    "xdg-desktop-portal-cutefish",
    "nord-heimdall",
    "nord-desktop-native",
    "nord-installer",
    "nord-toolkit-sdk",
    "nord-write",
    "nordos-cloud",
}


def installed_packages():
    result = subprocess.run(
        [
            "dpkg-query",
            "-W",
            "-f=${Package}\t${Version}\t${Status}\n",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    packages = {}

    for line in result.stdout.splitlines():
        name, version, status = line.split("\t", 2)

        if (
            name in TRACKED_PACKAGES
            and status == "install ok installed"
        ):
            packages[name] = version

    return packages


def system_inventory():
    return {
        "heimdallVersion": VERSION,
        "mode": "read-only",
        "inventoryBackend": "dpkg-query",
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "spaces": {
            name: {
                "path": path,
                "present": Path(path).is_dir(),
            }
            for name, path in SPACES.items()
        },
        "packages": installed_packages(),
    }


def update_plan(inventory, candidate):
    if candidate.get("formatVersion") != 1:
        raise ValueError("Unsupported composition format")

    if candidate.get("product") != "NordOS":
        raise ValueError("Incorrect target product")

    if candidate.get("architecture") != inventory["architecture"]:
        raise ValueError("Incompatible architecture")

    release = candidate.get("release")

    if not isinstance(release, str) or not release.strip():
        raise ValueError("Missing release identity")

    packages = candidate.get("packages")

    if not isinstance(packages, dict) or not packages:
        raise ValueError("Invalid package mapping")

    changes = []

    for name, target in sorted(packages.items()):
        if name not in TRACKED_PACKAGES:
            raise ValueError(f"Unknown package identity: {name}")

        if not isinstance(target, str) or not target.strip():
            raise ValueError(f"Invalid version: {name}")

        current = inventory["packages"].get(name)

        if current == target:
            action = "unchanged"
        elif current is None:
            action = "install"
        else:
            action = "version-change"

        changes.append({
            "package": name,
            "installed": current,
            "target": target,
            "action": action,
        })

    return {
        "release": release,
        "mode": "preview-only",
        "authenticated": False,
        "executionAuthorized": False,
        "changes": changes,
    }


def main():
    parser = argparse.ArgumentParser(prog="heimdall")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("status")

    plan = commands.add_parser("plan")
    plan.add_argument("composition", type=Path)

    verify = commands.add_parser("verify-release")
    verify.add_argument("composition", type=Path)
    verify.add_argument("--signature", type=Path, required=True)
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--artifacts", type=Path, required=True)

    stage = commands.add_parser("stage-release")
    stage.add_argument("composition", type=Path)
    stage.add_argument("--signature", type=Path, required=True)
    stage.add_argument("--public-key", type=Path, required=True)
    stage.add_argument("--artifacts", type=Path, required=True)
    stage.add_argument("--staging-root", type=Path, required=True)

    args = parser.parse_args()

    try:
        inventory = system_inventory()

        if args.command == "status":
            result = inventory
        elif args.command == "stage-release":
            result = stage_release(
                inventory,
                args.composition,
                args.signature,
                args.public_key,
                args.artifacts,
                args.staging_root,
                TRACKED_PACKAGES,
            )
        elif args.command == "verify-release":
            result = verify_release(
                inventory,
                args.composition,
                args.signature,
                args.public_key,
                args.artifacts,
                TRACKED_PACKAGES,
            )
        else:
            candidate = json.loads(args.composition.read_text())

            if not isinstance(candidate, dict):
                raise ValueError("Expected a composition object")

            result = update_plan(inventory, candidate)

        print(json.dumps(result, indent=2))
        return 0

    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
    ) as error:
        parser.exit(1, f"Heimdall: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
