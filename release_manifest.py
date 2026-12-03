"""Authenticated NordOS maintenance release verification."""

import hashlib
import json
import re
import subprocess
import tempfile

from pathlib import Path


FORMAT_VERSION = 2
PLATFORM_CONTRACT = 1


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate manifest field: {key}")
        result[key] = value

    return result


def authenticate(manifest, signature, public_key):
    raw = manifest.read_bytes()

    if not raw or len(raw) > 1024 * 1024:
        raise ValueError("Invalid manifest size")

    # Verify the exact bytes that will be parsed.
    with tempfile.TemporaryDirectory() as directory:
        verified_input = Path(directory) / "manifest.json"
        verified_input.write_bytes(raw)

        result = subprocess.run(
            [
                "openssl", "pkeyutl",
                "-verify", "-pubin",
                "-inkey", str(public_key),
                "-rawin",
                "-in", str(verified_input),
                "-sigfile", str(signature),
            ],
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            raise ValueError("Release signature verification failed")

    return json.loads(raw, object_pairs_hook=unique_object)


def nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def verify_artifact(path, expected_size, expected_digest):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing or invalid artifact: {path.name}")

    digest = hashlib.sha256()
    size = 0

    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)

            if size > expected_size:
                raise ValueError(f"Artifact size mismatch: {path.name}")

    if size != expected_size:
        raise ValueError(f"Artifact size mismatch: {path.name}")

    if digest.hexdigest() != expected_digest:
        raise ValueError(f"Artifact checksum mismatch: {path.name}")


def verify_release(
    inventory,
    manifest,
    signature,
    public_key,
    artifacts,
    tracked_packages,
):
    candidate = authenticate(manifest, signature, public_key)

    if not isinstance(candidate, dict):
        raise ValueError("Invalid composition")

    if type(candidate.get("formatVersion")) is not int:
        raise ValueError("Invalid composition format")

    if candidate["formatVersion"] != FORMAT_VERSION:
        raise ValueError("Unsupported composition format")

    if type(candidate.get("platformContract")) is not int:
        raise ValueError("Invalid platform contract")

    if candidate["platformContract"] != PLATFORM_CONTRACT:
        raise ValueError("Unsupported platform contract")

    if candidate.get("product") != "NordOS":
        raise ValueError("Incorrect target product")

    if candidate.get("architecture") != inventory["architecture"]:
        raise ValueError("Incompatible architecture")

    if not nonempty_string(candidate.get("release")):
        raise ValueError("Missing release identity")

    packages = candidate.get("packages")

    if not isinstance(packages, dict) or not packages:
        raise ValueError("Invalid package mapping")

    verified = []
    filenames = set()

    for name, package in sorted(packages.items()):
        if name not in tracked_packages:
            raise ValueError(f"Unknown package identity: {name}")

        if not isinstance(package, dict):
            raise ValueError(f"Invalid package record: {name}")

        required = {
            "fromVersion",
            "version",
            "artifact",
            "size",
            "sha256",
        }

        if set(package) != required:
            raise ValueError(f"Invalid package fields: {name}")

        current = inventory["packages"].get(name)
        previous = package["fromVersion"]
        target = package["version"]

        if previous is not None and not nonempty_string(previous):
            raise ValueError(f"Invalid source version: {name}")

        if not nonempty_string(target):
            raise ValueError(f"Invalid target version: {name}")

        if current != previous:
            raise ValueError(
                f"Installed version does not match release baseline: {name}"
            )

        filename = package["artifact"]
        size = package["size"]
        checksum = package["sha256"]

        if (
            not isinstance(filename, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]*", filename)
        ):
            raise ValueError(f"Invalid artifact filename: {name}")

        if filename in filenames:
            raise ValueError("Duplicate artifact filename")

        filenames.add(filename)

        if type(size) is not int or size <= 0:
            raise ValueError(f"Invalid artifact size: {name}")

        if (
            not isinstance(checksum, str)
            or not re.fullmatch(r"[0-9a-f]{64}", checksum)
        ):
            raise ValueError(f"Invalid SHA-256 digest: {name}")

        verify_artifact(artifacts / filename, size, checksum)

        verified.append({
            "package": name,
            "installed": current,
            "target": target,
            "artifact": filename,
            "size": size,
            "sha256": checksum,
            "action": (
                "unchanged" if current == target
                else "install" if current is None
                else "version-change"
            ),
        })

    return {
        "release": candidate["release"],
        "mode": "verified-preview",
        "authenticated": True,
        "artifactsVerified": True,
        "executionAuthorized": False,
        "packages": verified,
    }
