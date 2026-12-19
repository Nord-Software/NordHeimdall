"""Heimdall native application installation orchestration."""

import os
import stat

from pathlib import Path


class ApplicationInstallationError(ValueError):
    pass


def install_native_application(
    package_input,
    dependencies,
    store,
    trust_policy,
    architecture,
    *,
    approve_installation,
    approve_publication,
):
    """Coordinate a complete development installation workflow.

    Thor owns package transactions.
    Nord User API owns user-facing application registration.

    This interface is restricted to unprivileged development.
    """

    from nord_thor.inventory import PackageInventory
    from nord_thor.installation import (
        commit_transaction,
        installation_lock,
    )
    from nord_thor.publication import (
        publish_committed_application,
    )
    from nord_thor.staging import (
        stage_transaction,
        validate_staging_root,
    )
    from nord_user_api.api import UserAPI
    from nord_user_api.discovery import provision

    if os.geteuid() == 0:
        raise ApplicationInstallationError(
            "Development installation cannot run as root."
        )

    store = Path(store).absolute()

    validate_staging_root(store)

    inventory = PackageInventory(
        store / "inventory.sqlite3"
    )

    staging = store / "staging"

    with installation_lock(store):
        if not inventory.path.exists():
            inventory.initialize()

        information = inventory.path.lstat()

        if (
            not stat.S_ISREG(information.st_mode)
            or information.st_uid != os.geteuid()
            or information.st_nlink != 1
            or information.st_mode & 0o077
        ):
            raise ApplicationInstallationError(
                "Invalid development inventory."
            )

        staging.mkdir(mode=0o700, exist_ok=True)

        validate_staging_root(staging)

    staged = stage_transaction(
        package_input,
        dependencies,
        inventory,
        staging,
        architecture,
        trust_policy=trust_policy,
    )

    root = staged["plan"]["root"]

    selected = [
        item
        for item in staged["plan"]["packages"]
        if all(
            item[field] == root[field]
            for field in (
                "package", "version", "architecture"
            )
        )
    ]

    if len(selected) != 1:
        raise ApplicationInstallationError(
            "Invalid root package selection."
        )

    application = selected[0]

    # Match the existing publication bridge's capabilities
    # before committing any package records.
    if (
        application["type"] != "application"
        or len(application["applications"]) != 1
        or architecture != "x86_64"
        or application["architecture"] != architecture
        or any(
            entry["type"] != "library"
            or entry["architecture"] != architecture
            for entry in staged["plan"]["packages"] if entry != application
        )
    ):
        raise ApplicationInstallationError(
            "Unsupported native application publication."
        )

    identifier = application["applications"][0]

    committed = commit_transaction(
        staging,
        staged["transaction"],
        store,
        trust_policy,
        architecture,
        approve=approve_installation,
    )

    result = {
        "scope": "development-sandbox",
        "transaction": staged["transaction"],
        "receiptSha256": staged["receiptSha256"],
        "package": root["package"],
        "version": root["version"],
        "application": identifier,
        "state": "committed",
        "packageCommitted": True,
        "publicationConfirmed": False,
        "userProvisioned": False,
        "systemInstallationAuthorized": False,
        "installation": committed,
    }

    try:
        published = publish_committed_application(
            store,
            root["package"],
            root["version"],
            root["architecture"],
            trust_policy,
            approve=approve_publication,
            dependency_commit=committed if application["dependencies"] else None,
        )

    except Exception as error:
        return {
            **result,
            "failedPhase": "publication",
            "error": str(error),
            "errorType": type(error).__name__,
        }

    result.update({
        "state": "published",
        "publicationConfirmed": True,
        "publication": published,
    })

    try:
        api = UserAPI(
            home=Path(published["userSpace"]),
            application_space=Path(
                published["applicationSpace"]
            ),
        )

        registration = provision(
            api,
            identifier,
            report=lambda message: None,
        )

        discovered = [
            record
            for record in api.discover_applications()
            if record["id"] == identifier
        ]

        if len(discovered) != 1:
            raise ApplicationInstallationError(
                "Provisioned application is not discoverable."
            )

    except Exception as error:
        return {
            **result,
            "failedPhase": "provisioning",
            "error": str(error),
            "errorType": type(error).__name__,
        }

    return {
        **result,
        "state": "completed",
        "userProvisioned": True,
        "provisioning": registration,
        "discovery": discovered[0],
    }
