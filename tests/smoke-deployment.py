"""Exercise real Heimdall packages without modifying the host."""

import hashlib
import json
import subprocess
import sys
import tarfile

from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

from sandbox_deployment import SandboxDeployment
from staging import stage_release
from native_artifact import inspect_native


def field(package, name):
    fields = {
        "Package": "package",
        "Version": "version",
        "Architecture": "architecture",
    }

    with tarfile.open(package, mode="r:") as archive:
        with archive.extractfile("metadata.json") as stream:
            metadata = json.load(stream)

    inspect_native(
        package,
        {
            "package": metadata["package"],
            "target": metadata["version"],
        },
        "x86_64",
    )

    return metadata[fields[name]]


def prepare_transaction(
    sandbox, package, private_key, public_key
):
    identity = field(package, "Package")
    version = field(package, "Version")

    assert identity == "nord-heimdall"

    inventory = sandbox.inventory()

    manifest = {
        "formatVersion": 2,
        "platformContract": 1,
        "product": "NordOS",
        "architecture": inventory["architecture"],
        "release": f"deployment-test-{version}",
        "packages": {
            identity: {
                "fromVersion": inventory["packages"].get(
                    identity
                ),
                "version": version,
                "artifact": package.name,
                "size": package.stat().st_size,
                "sha256": hashlib.sha256(
                    package.read_bytes()
                ).hexdigest(),
            }
        },
    }

    composition = sandbox.root / "composition.json"
    signature = sandbox.root / "composition.sig"

    composition.write_text(
        json.dumps(manifest, indent=2)
    )

    subprocess.run(
        [
            "openssl", "pkeyutl", "-sign",
            "-inkey", str(private_key),
            "-rawin", "-in", str(composition),
            "-out", str(signature),
        ],
        check=True,
    )

    staging = sandbox.root / "staging"
    staging.mkdir(mode=0o700, exist_ok=True)

    result = stage_release(
        inventory,
        composition,
        signature,
        public_key,
        package.parent,
        staging,
        {"nord-heimdall"},
    )

    return Path(result["directory"])


def main():
    old_package = Path(sys.argv[1]).resolve(strict=True)
    new_package = Path(sys.argv[2]).resolve(strict=True)

    old_version = field(old_package, "Version")
    new_version = field(new_package, "Version")

    if old_version == new_version:
        raise ValueError("Distinct generation versions required")

    sandbox = SandboxDeployment()

    try:
        private_key = sandbox.root / "private.pem"
        public_key = sandbox.root / "public.pem"

        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(private_key),
            ],
            check=True,
        )

        subprocess.run(
            [
                "openssl", "pkey",
                "-in", str(private_key),
                "-pubout", "-out", str(public_key),
            ],
            check=True,
        )

        # Simulated User Space, outside installation generations.
        user_space = sandbox.root / "UserSpace"
        user_space.mkdir()

        document = user_space / "document.txt"
        document.write_text("Preserve this user document.")

        original_content = document.read_bytes()

        print("=== INSTALL INITIAL GENERATION ===")

        transaction = prepare_transaction(
            sandbox, old_package, private_key, public_key
        )

        initial = sandbox.activate(
            transaction, public_key
        )

        assert initial["current"]["version"] == old_version

        print(json.dumps(initial, indent=2))

        print("=== STAGE UPDATE ===")

        transaction = prepare_transaction(
            sandbox, new_package, private_key, public_key
        )

        print("=== TEST FAILED ACTIVATION ===")

        try:
            sandbox.activate(
                transaction,
                public_key,
                simulate_failure=True,
            )
        except RuntimeError as error:
            assert str(error) == (
                "Simulated pre-activation failure"
            )
        else:
            raise AssertionError("Expected activation failure")

        assert sandbox.state() == initial
        assert len(list(sandbox.generations.iterdir())) == 1

        print("PASS: Original generation remains active.")

        print("=== ACTIVATE NEW GENERATION ===")

        updated = sandbox.activate(
            transaction, public_key
        )

        assert updated["current"]["version"] == new_version
        assert updated["previous"] == initial["current"]

        version = subprocess.check_output(
            [
                "/usr/bin/python3", "-E", "-s", "-B",
                str(sandbox.entry_point(updated["current"])),
                "--version",
            ],
            text=True,
        ).strip()

        assert version == "0.4.0-dev"

        print(json.dumps(updated, indent=2))
        print("Running Heimdall:", version)

        print("=== REJECT REPLAY AGAINST UPDATED BASELINE ===")

        try:
            sandbox.activate(transaction, public_key)
        except ValueError as error:
            assert "baseline" in str(error)
        else:
            raise AssertionError("Expected baseline rejection")

        assert sandbox.state() == updated

        print("=== ROLL BACK ===")

        rolled_back = sandbox.rollback()

        assert rolled_back["current"] == initial["current"]
        assert rolled_back["previous"] == updated["current"]

        print(json.dumps(rolled_back, indent=2))

        assert document.read_bytes() == original_content

        print("PASS: User Space document preserved.")
        print("PASS: Installation, update and rollback.")

    finally:
        sandbox.close()


if __name__ == "__main__":
    main()
