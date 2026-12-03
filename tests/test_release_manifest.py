import hashlib
import json
import subprocess
import tempfile
import unittest

from pathlib import Path
from release_manifest import verify_release


class ReleaseTests(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        self.root = Path(self.directory.name)
        self.key = self.root / "test-private.pem"
        self.public = self.root / "test-public.pem"
        self.manifest = self.root / "composition.json"
        self.signature = self.root / "composition.sig"

        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(self.key),
            ],
            check=True,
            capture_output=True,
        )

        subprocess.run(
            [
                "openssl", "pkey",
                "-in", str(self.key),
                "-pubout",
                "-out", str(self.public),
            ],
            check=True,
            capture_output=True,
        )

        self.artifact = self.root / "test-payload.bin"
        self.payload = b"NordOS maintenance test payload"
        self.artifact.write_bytes(self.payload)

        self.inventory = {
            "architecture": "x86_64",
            "packages": {
                "nord-desktop-native": "1.0",
            },
        }

        self.candidate = {
            "formatVersion": 2,
            "platformContract": 1,
            "product": "NordOS",
            "architecture": "x86_64",
            "release": "test-release",
            "packages": {
                "nord-desktop-native": {
                    "fromVersion": "1.0",
                    "version": "2.0",
                    "artifact": self.artifact.name,
                    "size": len(self.payload),
                    "sha256": hashlib.sha256(
                        self.payload
                    ).hexdigest(),
                },
            },
        }

    def sign(self):
        self.manifest.write_text(json.dumps(self.candidate))

        subprocess.run(
            [
                "openssl", "pkeyutl",
                "-sign",
                "-inkey", str(self.key),
                "-rawin",
                "-in", str(self.manifest),
                "-out", str(self.signature),
            ],
            check=True,
            capture_output=True,
        )

    def verify(self):
        return verify_release(
            self.inventory,
            self.manifest,
            self.signature,
            self.public,
            self.root,
            {"nord-desktop-native"},
        )

    def test_valid_release(self):
        self.sign()
        result = self.verify()

        self.assertTrue(result["authenticated"])
        self.assertTrue(result["artifactsVerified"])
        self.assertFalse(result["executionAuthorized"])

    def test_modified_manifest(self):
        self.sign()
        self.manifest.write_bytes(
            self.manifest.read_bytes() + b" "
        )

        with self.assertRaises(ValueError):
            self.verify()

    def test_modified_artifact(self):
        self.sign()
        self.artifact.write_bytes(b"x" * len(self.payload))

        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_artifact(self):
        self.sign()
        self.artifact.unlink()

        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_installed_version(self):
        self.sign()
        self.inventory["packages"]["nord-desktop-native"] = "3.0"

        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_architecture(self):
        self.candidate["architecture"] = "aarch64"
        self.sign()

        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_platform_contract(self):
        self.candidate["platformContract"] = 999
        self.sign()

        with self.assertRaises(ValueError):
            self.verify()

    def test_unsafe_artifact_path(self):
        self.candidate["packages"]["nord-desktop-native"][
            "artifact"
        ] = "../outside.bin"

        self.sign()

        with self.assertRaises(ValueError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
