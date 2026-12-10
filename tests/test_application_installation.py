"""Cross-project native installation integration tests."""

import hashlib
import io
import json
import os
import plistlib
import subprocess
import tarfile
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from application_installation import (
    ApplicationInstallationError,
    install_native_application,
)

from nord_thor.authentication import (
    signature_message,
    verify_package,
)
from nord_thor.installation import InstallationError
from nord_thor.inventory import PackageInventory
from nord_thor.package import PackageError
from nord_thor.trust import PublisherTrustPolicy


class ApplicationInstallationTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.store = self.root / "store"
        self.store.mkdir(mode=0o700)

        self.package = self.root / "editor.npkg"
        self.signature = self.root / "editor.npkg.sig"
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"

        self.openssl(
            "genpkey",
            "-algorithm", "ED25519",
            "-out", str(self.private),
        )

        self.openssl(
            "pkey",
            "-in", str(self.private),
            "-pubout",
            "-out", str(self.public),
        )

        self.manifest = {
            "formatVersion": 1,
            "package": "nord-editor",
            "version": "1.0.0",
            "publisher": "nord-software",
            "type": "application",
            "architecture": "x86_64",
            "environment": "nordos",
            "dependencies": {},
            "applications": ["nord.editor"],
        }

        self.build()

        verified = verify_package(
            self.package,
            self.signature,
            self.public,
            "nord-software",
            "x86_64",
        )

        self.policy = PublisherTrustPolicy({
            "formatVersion": 1,
            "publishers": {
                "nord-software": {
                    "keys": [
                        verified["publisherKeySha256"]
                    ],
                    "packages": ["nord-editor"],
                    "applications": ["nord.editor"],
                }
            },
        })

    def openssl(self, *arguments):
        subprocess.run(
            ["/usr/bin/openssl", *arguments],
            capture_output=True,
            check=True,
        )

    def build(self):
        bundle = {
            "TypewriterID": "nord.editor",
            "CFBundleDisplayName": "Editor",
            "CFBundleShortVersionString": "1.0.0",
            "TypewriterExecution": {
                "environment": "nordos",
                "architecture": "amd64",
            },
            "NordOSRuntimeProfile": "isolated-graphical-v1",
        }

        files = {
            "payload/Editor.app/Contents/Info.plist": (
                plistlib.dumps(bundle),
                0o644,
            ),
            "payload/Editor.app/Contents/MacOS/launch": (
                b"#!/bin/sh\nexit 0\n",
                0o755,
            ),
        }

        checksums = {
            name: hashlib.sha256(data).hexdigest()
            for name, (data, mode) in files.items()
        }

        files["manifest.json"] = (
            json.dumps(self.manifest).encode(),
            0o644,
        )

        files["checksums.json"] = (
            json.dumps(checksums).encode(),
            0o644,
        )

        with tarfile.open(
            self.package,
            "w",
            format=tarfile.USTAR_FORMAT,
        ) as archive:
            for name, (data, mode) in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = mode

                archive.addfile(
                    member, io.BytesIO(data)
                )

        message = self.root / "message.bin"

        message.write_bytes(
            signature_message(
                hashlib.sha256(
                    self.package.read_bytes()
                ).hexdigest()
            )
        )

        self.openssl(
            "pkeyutl",
            "-sign",
            "-inkey", str(self.private),
            "-rawin",
            "-in", str(message),
            "-out", str(self.signature),
        )

    def install(self, installation=True, publication=True):
        # Only the isolated test fixture substitutes the
        # current UID for NordOS's production trusted UID.
        with patch(
            "nord_user_api.backends._TRUSTED_UID",
            os.geteuid(),
        ):
            return install_native_application(
                (
                    self.package,
                    self.signature,
                    self.public,
                    "nord-software",
                ),
                [],
                self.store,
                self.policy,
                "x86_64",
                approve_installation=lambda review: installation,
                approve_publication=lambda review: publication,
            )

    def installed(self):
        return PackageInventory(
            self.store / "inventory.sqlite3"
        ).installed()

    def test_complete_installation(self):
        result = self.install()

        self.assertEqual(result["state"], "completed")
        self.assertTrue(result["packageCommitted"])
        self.assertTrue(result["publicationConfirmed"])
        self.assertTrue(result["userProvisioned"])

        self.assertFalse(
            result["systemInstallationAuthorized"]
        )

        self.assertEqual(
            result["discovery"]["id"],
            "nord.editor",
        )

        self.assertEqual(len(self.installed()), 1)

        home = Path(
            result["publication"]["userSpace"]
        )

        pointers = list(
            (home / "Applications").glob("*.nord")
        )

        self.assertEqual(len(pointers), 1)

        self.assertFalse(
            pointers[0].stat().st_mode & 0o111
        )

    def test_installation_denied(self):
        with self.assertRaises(InstallationError):
            self.install(installation=False)

        self.assertEqual(self.installed(), [])

    def test_publication_denied(self):
        result = self.install(publication=False)

        self.assertEqual(result["state"], "committed")
        self.assertEqual(
            result["failedPhase"], "publication"
        )

        self.assertFalse(result["publicationConfirmed"])
        self.assertFalse(result["userProvisioned"])

        self.assertEqual(len(self.installed()), 1)

    def test_provisioning_failure_preserves_publication(self):
        with patch(
            "nord_user_api.discovery.provision",
            side_effect=RuntimeError(
                "Simulated provisioning failure"
            ),
        ):
            result = self.install()

        self.assertEqual(result["state"], "published")

        self.assertEqual(
            result["failedPhase"], "provisioning"
        )

        self.assertTrue(result["publicationConfirmed"])
        self.assertFalse(result["userProvisioned"])

        self.assertTrue(
            Path(
                result["publication"]["publication"]
            ).is_dir()
        )

        self.assertEqual(len(self.installed()), 1)

    def test_unsupported_package_rejected_before_commit(self):
        self.manifest["type"] = "library"
        self.manifest["applications"] = []

        self.build()

        with self.assertRaises(ApplicationInstallationError):
            self.install()

        self.assertEqual(self.installed(), [])

    def test_modified_package_rejected(self):
        self.package.write_bytes(
            self.package.read_bytes() + b"modified"
        )

        with self.assertRaises(PackageError):
            self.install()

        self.assertEqual(self.installed(), [])


if __name__ == "__main__":
    unittest.main()
