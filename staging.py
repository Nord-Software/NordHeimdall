"""Isolated, non-privileged maintenance transaction staging."""

import json
import os
import shutil
import stat
import subprocess
import tempfile
import uuid

from pathlib import Path

from release_manifest import verify_release
from native_artifact import inspect_native


def copy_regular(source, destination, maximum):
    """Copy a bounded regular file without following symlinks."""

    fd = os.open(
        source,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )

    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Not a regular file: {source}")

        if info.st_size > maximum:
            raise ValueError(f"Input exceeds size limit: {source}")

        size = 0

        with destination.open("xb") as output:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)

                if size > maximum:
                    raise ValueError(
                        f"Input exceeds size limit: {source}"
                    )

                output.write(chunk)

            output.flush()
            os.fsync(output.fileno())


def deb_field(path, field):
    result = subprocess.run(
        ["dpkg-deb", "--field", str(path), field],
        capture_output=True,
        text=True,
        check=True,
    )

    return result.stdout.strip()


def inspect_deb(path, package, architecture):
    if path.suffix != ".deb":
        raise ValueError("Unsupported transitional artifact format")

    expected_arch = {
        "x86_64": "amd64",
        "aarch64": "arm64",
    }.get(architecture)

    if expected_arch is None:
        raise ValueError("Unsupported target architecture")

    if deb_field(path, "Package") != package["package"]:
        raise ValueError("Internal package identity mismatch")

    if deb_field(path, "Version") != package["target"]:
        raise ValueError("Internal package version mismatch")

    if deb_field(path, "Architecture") not in {
        expected_arch, "all"
    }:
        raise ValueError("Internal package architecture mismatch")


def inspect_artifact(path, package, architecture):
    if path.suffix == ".nordpkg":
        return inspect_native(path, package, architecture)

    if path.suffix == ".deb":
        return inspect_deb(path, package, architecture)

    raise ValueError("Unsupported deployment artifact format")


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)

    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage_release(
    inventory,
    manifest,
    signature,
    public_key,
    artifacts,
    staging_root,
    tracked_packages,
):
    root_info = staging_root.lstat()

    if (
        not stat.S_ISDIR(root_info.st_mode)
        or root_info.st_uid != os.geteuid()
        or root_info.st_mode & 0o077
    ):
        raise ValueError(
            "Staging root must be a private, owned directory"
        )

    staging_root = staging_root.resolve()

    pending = Path(tempfile.mkdtemp(
        prefix=".pending-",
        dir=staging_root,
    ))

    try:
        payload = pending / "artifacts"
        payload.mkdir(mode=0o700)

        local_manifest = pending / "composition.json"
        local_signature = pending / "composition.sig"
        local_key = pending / "verification-key.pem"

        copy_regular(manifest, local_manifest, 1024 * 1024)
        copy_regular(signature, local_signature, 65536)
        copy_regular(public_key, local_key, 65536)

        plan = verify_release(
            inventory,
            local_manifest,
            local_signature,
            local_key,
            artifacts,
            tracked_packages,
        )

        for package in plan["packages"]:
            filename = package["artifact"]

            copy_regular(
                artifacts / filename,
                payload / filename,
                package["size"],
            )

        # Verify the staged copies, not just the originals.
        plan = verify_release(
            inventory,
            local_manifest,
            local_signature,
            local_key,
            payload,
            tracked_packages,
        )

        for package in plan["packages"]:
            inspect_artifact(
                payload / package["artifact"],
                package,
                inventory["architecture"],
            )

        formats = {
            Path(package["artifact"]).suffix
            for package in plan["packages"]
        }

        if len(formats) != 1:
            raise ValueError("Mixed artifact formats are unsupported")

        backend = (
            "nord-native"
            if formats == {".nordpkg"}
            else "transitional-deb"
        )

        transaction = uuid.uuid4().hex

        receipt = {
            "formatVersion": 1,
            "transaction": transaction,
            "state": "staged",
            "release": plan["release"],
            "backend": backend,
            "verificationKeySource": "caller-supplied",
            "artifactsVerified": True,
            "metadataVerified": True,
            "executionAuthorized": False,
            "packages": plan["packages"],
        }

        with (pending / "receipt.json").open("x") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        sync_directory(payload)
        sync_directory(pending)

        destination = staging_root / transaction

        pending.rename(destination)
        sync_directory(staging_root)

        return {
            **receipt,
            "directory": str(destination),
        }

    finally:
        if pending.exists():
            shutil.rmtree(pending)
