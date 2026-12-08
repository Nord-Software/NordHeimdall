"""Native NordOS deployment artifact inspection."""

import json
import tarfile

from pathlib import PurePosixPath
from release_manifest import unique_object


FORMAT_VERSION = 1
MAX_METADATA = 65536
MAX_FILE_SIZE = 256 * 1024 * 1024
MAX_PAYLOAD_SIZE = 1024 * 1024 * 1024
MAX_ENTRIES = 10000


def inspect_native(path, package, architecture):
    if path.suffix != ".nordpkg":
        raise ValueError("Unsupported native artifact format")

    metadata = None
    seen = set()
    files = set()
    directories = set()
    total = 0

    with tarfile.open(path, mode="r:") as archive:
        for index, member in enumerate(archive):
            if index >= MAX_ENTRIES:
                raise ValueError("Too many archive entries")

            name = member.name
            relative = PurePosixPath(name)

            if (
                relative.is_absolute()
                or ".." in relative.parts
                or str(relative) != name
                or name in seen
            ):
                raise ValueError(f"Unsafe archive entry: {name}")

            seen.add(name)

            if name == "metadata.json":
                if (
                    not member.isfile()
                    or member.size <= 0
                    or member.size > MAX_METADATA
                ):
                    raise ValueError("Invalid package metadata")

                with archive.extractfile(member) as stream:
                    metadata = json.loads(
                        stream.read(),
                        object_pairs_hook=unique_object,
                    )

                continue

            if name == "payload" and member.isdir():
                directories.add(name)
                continue

            if not name.startswith("payload/"):
                raise ValueError(f"Unexpected archive entry: {name}")

            if member.isdir():
                directories.add(name)
                continue

            if (
                not member.isfile()
                or member.issparse()
                or member.size < 0
                or member.size > MAX_FILE_SIZE
                or member.mode & 0o7000
            ):
                raise ValueError(f"Unsafe payload entry: {name}")

            total += member.size

            if total > MAX_PAYLOAD_SIZE:
                raise ValueError("Payload exceeds size limit")

            files.add(name)

    if not isinstance(metadata, dict):
        raise ValueError("Missing package metadata")

    if set(metadata) != {
        "formatVersion", "package", "version", "architecture"
    }:
        raise ValueError("Invalid metadata fields")

    if (
        type(metadata["formatVersion"]) is not int
        or metadata["formatVersion"] != FORMAT_VERSION
    ):
        raise ValueError("Unsupported package format")

    if metadata["package"] != package["package"]:
        raise ValueError("Internal package identity mismatch")

    if metadata["version"] != package["target"]:
        raise ValueError("Internal package version mismatch")

    if metadata["architecture"] not in (architecture, "all"):
        raise ValueError("Internal package architecture mismatch")

    if not files:
        raise ValueError("Empty package payload")

    for name in files | directories:
        if any(
            str(parent) in files
            for parent in PurePosixPath(name).parents
        ):
            raise ValueError("Conflicting payload paths")

    return metadata
