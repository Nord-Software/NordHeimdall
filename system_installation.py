"""Heimdall's protected native installation interface."""

import os
import re
import subprocess
import sys

from pathlib import Path


THOR_ADMIN = Path("/usr/bin/nord-thor-admin")

PACKAGE_FILENAME = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.npkg"
)

PUBLISHER_IDENTIFIER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
)


class InstallationError(ValueError):
    pass


def install_application(package, publisher, *, graphical_consent=False):
    """Delegate an administrative installation to Thor.

    Thor remains responsible for package authentication,
    transaction approval, commitment and publication.

    User Space provisioning remains unprivileged.
    """

    if os.geteuid() != 0:
        raise InstallationError(
            "Administrative installation authority required."
        )

    if not sys.stdin.isatty():
        raise InstallationError(
            "Interactive administrative console required."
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
        or not PUBLISHER_IDENTIFIER.fullmatch(publisher)
    ):
        raise InstallationError(
            "Invalid publisher identity."
        )

    if not THOR_ADMIN.is_file():
        raise InstallationError(
            "Thor installation authority unavailable."
        )

    process = subprocess.run(
        ([str(THOR_ADMIN), package, '--publisher', publisher] + (["--graphical-consent"] if graphical_consent else [])),
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C",
        },
        check=False,
    )

    return process.returncode
