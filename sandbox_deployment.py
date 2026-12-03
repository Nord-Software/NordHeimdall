"""Experimental generation deployment in a disposable environment."""

import json
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import uuid

from pathlib import Path, PurePosixPath

from release_manifest import verify_release
from staging import inspect_deb, sync_directory


IDENTITY = "nord-heimdall"

SERVICE = Path(
    "ApplicationSpace/NordOS/System/Services/Heimdall"
)

EXPECTED_FILES = {
    str(SERVICE / "heimdall.py"),
    str(SERVICE / "release_manifest.py"),
    str(SERVICE / "staging.py"),
    "usr/bin/heimdall",
}


class SandboxDeployment:

    def __init__(self):
        if os.geteuid() == 0:
            raise ValueError("Do not run this prototype as root")

        self.temporary = tempfile.TemporaryDirectory(
            prefix="heimdall-deployment-"
        )

        self.root = Path(self.temporary.name)
        self.generations = self.root / "generations"
        self.generations.mkdir(mode=0o700)

        self.state_path = self.root / "active.json"

    def close(self):
        self.temporary.cleanup()

    def state(self):
        if not self.state_path.exists():
            return {
                "current": None,
                "previous": None,
            }

        return json.loads(self.state_path.read_text())

    def inventory(self):
        current = self.state()["current"]

        return {
            "architecture": platform.machine(),
            "packages": (
                {IDENTITY: current["version"]}
                if current else {}
            ),
        }

    def publish_state(self, state):
        fd, name = tempfile.mkstemp(
            prefix=".state-",
            dir=self.root,
        )

        temporary = Path(name)

        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(state, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())

            os.replace(temporary, self.state_path)
            sync_directory(self.root)

        finally:
            temporary.unlink(missing_ok=True)

    def extract_payload(self, artifact, destination):
        # Extract only explicitly permitted Heimdall files.
        # Debian maintainer scripts are never executed.

        permitted_directories = {"."}

        for filename in EXPECTED_FILES:
            permitted_directories.update(
                str(parent)
                for parent in PurePosixPath(filename).parents
            )

        seen = set()

        with tempfile.TemporaryFile() as archive:
            subprocess.run(
                ["dpkg-deb", "--fsys-tarfile", str(artifact)],
                stdout=archive,
                check=True,
            )

            archive.seek(0)

            with tarfile.open(
                fileobj=archive, mode="r:"
            ) as package:

                for member in package:
                    path = PurePosixPath(member.name)

                    if path.is_absolute() or ".." in path.parts:
                        raise ValueError("Unsafe payload path")

                    name = str(path)

                    if member.isdir():
                        if name not in permitted_directories:
                            raise ValueError(
                                f"Unexpected directory: {name}"
                            )

                        continue

                    if (
                        not member.isfile()
                        or name not in EXPECTED_FILES
                        or name in seen
                        or member.size > 8 * 1024 * 1024
                    ):
                        raise ValueError(
                            f"Unexpected payload entry: {name}"
                        )

                    target = destination / name
                    target.parent.mkdir(
                        parents=True, exist_ok=True
                    )

                    with package.extractfile(member) as source:
                        with target.open("xb") as output:
                            shutil.copyfileobj(source, output)
                            output.flush()
                            os.fsync(output.fileno())

                    target.chmod(
                        0o755 if name == "usr/bin/heimdall"
                        else 0o644
                    )

                    seen.add(name)

        if seen != EXPECTED_FILES:
            raise ValueError("Incomplete Heimdall payload")

        for directory, _, _ in os.walk(
            destination, topdown=False
        ):
            sync_directory(Path(directory))

    def entry_point(self, generation):
        return (
            self.generations
            / generation["generation"]
            / SERVICE
            / "heimdall.py"
        )

    def health_check(self, generation):
        result = subprocess.run(
            [
                "/usr/bin/python3", "-E", "-s", "-B",
                str(self.entry_point(generation)),
                "--help",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )

        if "usage: heimdall" not in result.stdout:
            raise ValueError("Heimdall health check failed")

    def activate(
        self,
        transaction,
        trusted_key,
        simulate_failure=False,
    ):
        # Never trust the transaction receipt as authorization.
        # Reverify against the sandbox baseline and supplied key.

        inventory = self.inventory()

        plan = verify_release(
            inventory,
            transaction / "composition.json",
            transaction / "composition.sig",
            trusted_key,
            transaction / "artifacts",
            {IDENTITY},
        )

        packages = plan["packages"]

        if len(packages) != 1:
            raise ValueError("Only Heimdall is supported")

        package = packages[0]

        if package["action"] == "unchanged":
            raise ValueError("No update required")

        artifact = (
            transaction / "artifacts" / package["artifact"]
        )

        inspect_deb(
            artifact, package, inventory["architecture"]
        )

        generation = {
            "generation": uuid.uuid4().hex,
            "version": package["target"],
        }

        destination = (
            self.generations / generation["generation"]
        )

        destination.mkdir(mode=0o700)

        # Prepare and validate before changing active state.
        try:
            self.extract_payload(artifact, destination)
            sync_directory(self.generations)

            self.health_check(generation)

            if simulate_failure:
                raise RuntimeError(
                    "Simulated pre-activation failure"
                )

        except Exception:
            shutil.rmtree(destination)
            raise

        old = self.state()

        self.publish_state({
            "current": generation,
            "previous": old["current"],
        })

        return self.state()

    def rollback(self):
        state = self.state()

        if state["previous"] is None:
            raise ValueError("No previous generation")

        self.health_check(state["previous"])

        self.publish_state({
            "current": state["previous"],
            "previous": state["current"],
        })

        return self.state()
