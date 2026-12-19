"""Heimdall read-only maintenance prototype."""

import argparse
import json
import os
import platform
import pwd
import re
import subprocess
from pathlib import Path

from release_manifest import verify_release
from staging import stage_release
from system_installation import (
    install_application,
    remove_application,
)
from request_review import review_request, review_session
from installation_requests import (
    pending_requests,
    request_installation,
)


VERSION = "0.4.0-dev"

SPACES = {
    "user": "/UserSpace",
    "application": "/ApplicationSpace",
    "kernel": "/KernelSpace",
}

# Transitional package identities, not permanent Nord identities.
TRACKED_PACKAGES = {
    "nordos-foundation",
    "nord-compositor",
    "nord-framework",
    "nord-toolkit",
    "nord-display-manager",
    "nord-desktop-portal",
    "nord-settings",
    "nord-files",
    "nord-terminal",
    "nord-software-center",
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
    "nord-thor",
    "nord-desktop-native",
    "nord-installer",
    "nord-toolkit-sdk",
    "nord-write",
    "nordos-cloud",
}


COMPOSITION_PATH = Path(
    "/ApplicationSpace/NordOS/System/Resources/composition.json"
)


def installed_packages(composition_path=None):
    path = COMPOSITION_PATH if composition_path is None else Path(composition_path)

    composition = json.loads(path.read_text())

    if not isinstance(composition, dict):
        raise ValueError("Invalid installed composition")

    if composition.get("formatVersion") != 1:
        raise ValueError("Unsupported installed composition format")

    if composition.get("product") != "NordOS":
        raise ValueError("Incorrect installed product")

    if composition.get("architecture") != platform.machine():
        raise ValueError("Incompatible installed architecture")

    release = composition.get("release")

    if not isinstance(release, str) or not release.strip():
        raise ValueError("Missing installed release identity")

    packages = composition.get("packages")

    if not isinstance(packages, dict) or not packages:
        raise ValueError("Invalid installed component mapping")

    for name, version in packages.items():
        if name not in TRACKED_PACKAGES:
            raise ValueError(f"Unknown installed component: {name}")

        if not isinstance(version, str) or not version.strip():
            raise ValueError(f"Invalid installed version: {name}")

    return dict(packages)


def system_inventory():
    return {
        "heimdallVersion": VERSION,
        "mode": "read-only",
        "inventoryBackend": "nord-composition",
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


# User-session application management.
# Never invoke this client through a privileged installer.

USER_API_LOCATIONS = (
    Path("/usr/bin/nord-user-api"),
    Path("/usr/local/bin/nord-user-api"),
)

APPLICATION_IDENTIFIER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
)


def assert_user_session():
    uid = os.geteuid()

    if uid == 0:
        raise ValueError(
            "Application management requires a user session."
        )

    try:
        account = pwd.getpwuid(uid).pw_name
    except KeyError as error:
        raise ValueError(
            "Unknown user-session identity."
        ) from error

    if account in ("nord-install", "nord-payload"):
        raise ValueError(
            "Installation identities cannot manage User Space."
        )


def user_api_request(operation, application=None):
    """Communicate with the User API as the current user."""

    assert_user_session()

    if operation not in (
        "applications.discover",
        "applications.provision",
        "applications.unprovision"
    ):
        raise ValueError("Unsupported application operation.")

    request = {
        "version": 1,
        "operation": operation,
    }

    if operation in (
        "applications.provision",
        "applications.unprovision",
    ):
        if (
            not isinstance(application, str)
            or not APPLICATION_IDENTIFIER.fullmatch(application)
        ):
            raise ValueError("Invalid application identity.")

        request["application"] = application

    elif application is not None:
        raise ValueError("Unexpected application identity.")

    executable = next(
        (
            path for path in USER_API_LOCATIONS
            if path.is_file() and os.access(path, os.X_OK)
        ),
        None
    )

    if executable is None:
        raise ValueError("Nord User API is not installed.")

    process = subprocess.run(
        [str(executable), "request"],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    try:
        response = json.loads(process.stdout)
    except (ValueError, TypeError) as error:
        raise ValueError(
            "Invalid response from Nord User API."
        ) from error

    if (
        not isinstance(response, dict)
        or type(response.get("version")) is not int
        or response["version"] != 1
        or type(response.get("ok")) is not bool
    ):
        raise ValueError(
            "Incompatible Nord User API response."
        )

    if process.returncode != 0 or not response["ok"]:
        message = response.get("error")

        if not isinstance(message, str):
            message = "User API request failed."

        raise ValueError(message)

    if "result" not in response:
        raise ValueError("Missing User API result.")

    return response["result"]


def discover_applications():
    """Retrieve applications exposed to the current user."""

    result = user_api_request("applications.discover")

    if not isinstance(result, list):
        raise ValueError("Invalid application catalog.")

    identifiers = set()

    for app in result:
        if not isinstance(app, dict):
            raise ValueError("Invalid application record.")

        identifier = app.get("id")

        if (
            not isinstance(identifier, str)
            or not APPLICATION_IDENTIFIER.fullmatch(identifier)
            or identifier in identifiers
            or not isinstance(app.get("name"), str)
            or app.get("status") != "installed"
            or type(app.get("runtime_available")) is not bool
        ):
            raise ValueError("Invalid application record.")

        identifiers.add(identifier)

    return result


def provision_application(application):
    """Expose an existing installation to the current user."""

    result = user_api_request(
        "applications.provision",
        application
    )

    if (
        not isinstance(result, dict)
        or result.get("application") != application
        or result.get("status") not in (
            "provisioned",
            "already_registered"
        )
    ):
        raise ValueError("Invalid provisioning result.")

    return result


def unprovision_application(application):
    """Remove an uninstalled application's User Space pointers."""

    result = user_api_request(
        "applications.unprovision",
        application,
    )

    if (
        not isinstance(result, dict)
        or result.get("application") != application
        or result.get("status") != "unprovisioned"
        or type(result.get("removed")) is not int
        or result["removed"] < 0
    ):
        raise ValueError("Invalid deprovisioning result.")

    return result


def main():
    parser = argparse.ArgumentParser(prog="heimdall")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument(
        "--graphical-consent",
        action="store_true",
        help="Request graphical consent during administrative review",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("status")
    commands.add_parser("applications")
    requests = commands.add_parser("installation-requests")
    requests.add_argument("--all", action="store_true")

    session = commands.add_parser("review-session-installations")
    session.add_argument("uid", type=int)
    session.add_argument("descriptor", type=int)
    session.add_argument("--request-id", help="Review only this request from the desktop user")
    session.add_argument("--administrator-uid", type=int, help="PAM account selected by the system launcher")

    review = commands.add_parser("review-installation-request")
    review.add_argument("request")

    deny = commands.add_parser("deny-installation-request")
    deny.add_argument("request")

    request = commands.add_parser("request-installation")
    request.add_argument("package")
    request.add_argument("--publisher", required=True)

    install = commands.add_parser("install-application")
    install.add_argument("package")
    install.add_argument("--publisher", required=True)

    provision = commands.add_parser("provision-application")
    provision.add_argument("application")

    remove = commands.add_parser("remove-application")
    remove.add_argument("package")
    remove.add_argument("version")
    remove.add_argument("--user", required=True)

    unprovision = commands.add_parser("unprovision-application")
    unprovision.add_argument("application")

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

    if (
        args.graphical_consent
        and args.command != "review-installation-request"
    ):
        parser.error(
            "--graphical-consent requires review-installation-request"
        )

    try:
        if args.command == "review-session-installations":
            return review_session(args.uid, args.descriptor, request_id=args.request_id,
                                  administrator_uid=args.administrator_uid)

        if args.command == "installation-requests":
            print(json.dumps(pending_requests(args.all), indent=2))
            return 0

        if args.command in (
            "review-installation-request",
            "deny-installation-request",
        ):
            decision = (
                "review"
                if args.command == "review-installation-request"
                else "deny"
            )

            result = review_request(args.request, decision, **({"graphical_consent": True} if args.graphical_consent else {}))
            print(json.dumps(result, indent=2))

            return 1 if result["state"] == "failed" else 0

        if args.command == "request-installation":
            assert_user_session()
            print(json.dumps(
                request_installation(
                    args.package,
                    args.publisher,
                ),
                indent=2,
            ))
            return 0

        if args.command == "install-application":
            return install_application(
                args.package,
                args.publisher,
            )

        if args.command == "applications":
            print(json.dumps(
                discover_applications(), indent=2
            ))
            return 0

        if args.command == "provision-application":
            print(json.dumps(
                provision_application(args.application),
                indent=2
            ))
            return 0

        if args.command == "remove-application":
            result = remove_application(
                args.package,
                args.version,
                args.user,
            )

            print(json.dumps(result, indent=2))

            return 0 if result["userUnprovisioned"] else 1

        if args.command == "unprovision-application":
            print(json.dumps(
                unprovision_application(args.application),
                indent=2,
            ))
            return 0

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
