"""Heimdall's protected native installation interface."""

import json
import os
import pwd
import re
import subprocess
import sys

from pathlib import Path


SYSTEM_ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C",
}

THOR_ADMIN = Path("/usr/bin/nord-thor-admin")

PACKAGE_FILENAME = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.npkg"
)

IDENTIFIER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
)


class InstallationError(ValueError):
    pass


def installation_command(package, publisher):
    """Delegate an administrative installation to Thor.

    Thor remains responsible for package authentication,
    transaction approval, commitment and publication.

    User Space provisioning remains unprivileged.
    """

    if os.geteuid() != 0:
        raise InstallationError(
            "Administrative installation authority required."
        )

    if (
        not isinstance(package, str)
        or not PACKAGE_FILENAME.fullmatch(package)
    ):
        raise InstallationError(
            "Invalid native package filename."
        )

    if (
        not isinstance(publisher, str)
        or not IDENTIFIER.fullmatch(publisher)
    ):
        raise InstallationError(
            "Invalid publisher identity."
        )

    if not THOR_ADMIN.is_file():
        raise InstallationError(
            "Thor installation authority unavailable."
        )

    return [str(THOR_ADMIN), package, "--publisher", publisher]


def install_application(package, publisher, *, graphical_consent=False):
    command = installation_command(package, publisher)
    if not sys.stdin.isatty():
        raise InstallationError(
            "Interactive administrative console required."
        )

    if graphical_consent:
        command.append("--graphical-consent")

    process = subprocess.run(
        command,
        env=SYSTEM_ENVIRONMENT,
        check=False,
    )

    return process.returncode


def install_for_session(package, publisher, account, channel):
    """Return only the application identity verified by Thor after publication."""
    command = installation_command(package, publisher)
    descriptor = channel.fileno()
    if account.pw_uid <= 0 or descriptor < 3:
        raise InstallationError("Invalid session authority.")

    process = subprocess.run(
        [*command, "--protected-session", str(account.pw_uid), str(descriptor)],
        pass_fds=(descriptor,),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        env=SYSTEM_ENVIRONMENT,
        check=False,
    )
    if process.returncode != 0:
        raise InstallationError("Protected installation did not complete.")

    result = json.loads(process.stdout)
    identifier = result.get("application")
    publication = result.get("publication")
    if (
        result.get("state") != "published"
        or result.get("systemInstallationAuthorized") is not True
        or result.get("publicationConfirmed") is not True
        or not isinstance(identifier, str)
        or not IDENTIFIER.fullmatch(identifier)
        or not isinstance(publication, dict)
        or publication.get("state") != "published"
        or publication.get("application") != identifier
    ):
        raise InstallationError("Unconfirmed publication.")
    return identifier


def provision_for_session(account, identifier):
    """Have the existing unprivileged Heimdall client ask the User API."""
    if (
        os.geteuid() != 0 or account.pw_uid <= 0
        or pwd.getpwuid(account.pw_uid) != account
        or not IDENTIFIER.fullmatch(identifier)
    ):
        raise InstallationError("Invalid provisioning identity.")

    result = subprocess.run(
        ["/usr/bin/heimdall", "provision-application", identifier],
        user=account.pw_uid,
        group=account.pw_gid,
        extra_groups=[],
        cwd="/",
        env={
            **SYSTEM_ENVIRONMENT,
            "HOME": account.pw_dir,
            "USER": account.pw_name,
            "LOGNAME": account.pw_name,
            "XDG_RUNTIME_DIR": f"/run/user/{account.pw_uid}",
        },
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        timeout=65,
        check=False,
    )
    return result.returncode == 0
