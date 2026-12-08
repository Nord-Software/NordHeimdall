import hashlib
import io
import json
import tarfile
import unittest

from pathlib import Path
from test_release_manifest import ReleaseTests


class NativeStagingTests(unittest.TestCase):

    def setUp(self):
        self.fixture = ReleaseTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def prepare(self, identity="nord-desktop-native"):
        fixture = self.fixture

        fixture.artifact = fixture.root / "test-package.nordpkg"

        metadata = {
            "formatVersion": 1,
            "package": identity,
            "version": "2.0",
            "architecture": "x86_64",
        }

        with tarfile.open(fixture.artifact, "w") as archive:
            data = json.dumps(metadata).encode()

            entry = tarfile.TarInfo("metadata.json")
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))

            data = b"Nord native deployment test"

            entry = tarfile.TarInfo(
                "payload/ApplicationSpace/NordOS/test.txt"
            )
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))

        data = fixture.artifact.read_bytes()

        fixture.candidate["packages"][
            "nord-desktop-native"
        ].update({
            "artifact": fixture.artifact.name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

        fixture.staging_root = fixture.root / "staging"
        fixture.staging_root.mkdir(mode=0o700)

        fixture.sign()

    def test_valid_native_transaction(self):
        self.prepare()

        result = self.fixture.stage()

        self.assertEqual(result["backend"], "nord-native")
        self.assertEqual(result["state"], "staged")
        self.assertTrue(result["artifactsVerified"])
        self.assertTrue(result["metadataVerified"])
        self.assertFalse(result["executionAuthorized"])

        destination = Path(result["directory"])

        self.assertTrue(
            (destination / "receipt.json").is_file()
        )

    def test_invalid_internal_identity(self):
        self.prepare(identity="wrong-package")

        with self.assertRaises(ValueError):
            self.fixture.stage()

        self.assertEqual(
            list(self.fixture.staging_root.iterdir()), []
        )

    def test_modified_artifact_rejected(self):
        self.prepare()

        self.fixture.artifact.write_bytes(b"modified")

        with self.assertRaises(ValueError):
            self.fixture.stage()

    def test_multiple_transactions(self):
        self.prepare()

        first = self.fixture.stage()
        second = self.fixture.stage()

        self.assertNotEqual(
            first["transaction"], second["transaction"]
        )


if __name__ == "__main__":
    unittest.main()
