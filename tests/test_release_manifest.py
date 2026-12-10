import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest

from pathlib import Path
from release_manifest import verify_release
from staging import stage_release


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


    def prepare_deb(self, package="nord-desktop-native"):
        if shutil.which("dpkg-deb") is None:
            self.skipTest(
                "Legacy Debian compatibility requires dpkg-deb."
            )

        source = self.root / "package"
        control = source / "DEBIAN"
        control.mkdir(parents=True)

        control.chmod(0o755)

        fields = [
            f"Package: {package}",
            "Version: 2.0",
            "Architecture: amd64",
            "Maintainer: Nord Test <test@example.invalid>",
            "Description: Heimdall staging fixture",
        ]

        (control / "control").write_text(
            chr(10).join(fields) + chr(10)
        )

        self.artifact = self.root / "test-package.deb"

        subprocess.run(
            [
                "dpkg-deb", "--build", "--root-owner-group",
                str(source), str(self.artifact),
            ],
            check=True,
            capture_output=False,
        )

        data = self.artifact.read_bytes()

        self.candidate["packages"]["nord-desktop-native"].update({
            "artifact": self.artifact.name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

        self.staging_root = self.root / "staging"
        self.staging_root.mkdir(mode=0o700)

        self.sign()

    def stage(self):
        return stage_release(
            self.inventory,
            self.manifest,
            self.signature,
            self.public,
            self.root,
            self.staging_root,
            {"nord-desktop-native"},
        )

    def test_stage_valid_package(self):
        self.prepare_deb()

        result = self.stage()

        self.assertEqual(result["state"], "staged")
        self.assertTrue(result["metadataVerified"])
        self.assertFalse(result["executionAuthorized"])

        destination = Path(result["directory"])

        self.assertTrue((destination / "receipt.json").is_file())

        self.assertEqual(
            (destination / "artifacts" / self.artifact.name).read_bytes(),
            self.artifact.read_bytes(),
        )

    def test_stage_wrong_internal_identity(self):
        self.prepare_deb(package="wrong-package")

        with self.assertRaises(ValueError):
            self.stage()

        self.assertEqual(list(self.staging_root.iterdir()), [])

    def test_stage_modified_package(self):
        self.prepare_deb()
        self.artifact.write_bytes(b"modified")

        with self.assertRaises(ValueError):
            self.stage()

        self.assertEqual(list(self.staging_root.iterdir()), [])

    def test_stage_insecure_directory(self):
        self.prepare_deb()
        self.staging_root.chmod(0o777)

        with self.assertRaises(ValueError):
            self.stage()

    def test_stage_multiple_transactions(self):
        self.prepare_deb()

        first = self.stage()
        second = self.stage()

        self.assertNotEqual(
            first["transaction"],
            second["transaction"],
        )

        self.assertEqual(len(list(self.staging_root.iterdir())), 2)


if __name__ == "__main__":
    unittest.main()
