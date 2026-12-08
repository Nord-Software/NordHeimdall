import io
import json
import tarfile
import tempfile
import unittest

from pathlib import Path
from native_artifact import inspect_native


class NativeArtifactTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.nordpkg"

        self.metadata = {
            "formatVersion": 1,
            "package": "nord-heimdall",
            "version": "1.0",
            "architecture": "all",
        }

        self.package = {
            "package": "nord-heimdall",
            "target": "1.0",
        }

    def build(self, name="payload/usr/bin/heimdall",
              kind=tarfile.REGTYPE, duplicate=False):
        with tarfile.open(self.path, "w") as archive:
            data = json.dumps(self.metadata).encode()
            member = tarfile.TarInfo("metadata.json")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

            member = tarfile.TarInfo(name)
            member.type = kind

            if kind == tarfile.REGTYPE:
                member.size = 4
                archive.addfile(member, io.BytesIO(b"test"))

                if duplicate:
                    archive.addfile(member, io.BytesIO(b"test"))
            else:
                member.linkname = "/etc/passwd"
                archive.addfile(member)

    def inspect(self):
        return inspect_native(
            self.path, self.package, "x86_64"
        )

    def test_valid_artifact(self):
        self.build()
        self.assertEqual(self.inspect(), self.metadata)

    def test_wrong_identity(self):
        self.metadata["package"] = "wrong-package"
        self.build()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_wrong_version(self):
        self.metadata["version"] = "2.0"
        self.build()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_wrong_architecture(self):
        self.metadata["architecture"] = "aarch64"
        self.build()
        with self.assertRaises(ValueError):
            self.inspect()

    def test_path_traversal(self):
        self.build("payload/../../outside")
        with self.assertRaises(ValueError):
            self.inspect()

    def test_absolute_path(self):
        self.build("/etc/passwd")
        with self.assertRaises(ValueError):
            self.inspect()

    def test_symlink_rejected(self):
        self.build(kind=tarfile.SYMTYPE)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_hardlink_rejected(self):
        self.build(kind=tarfile.LNKTYPE)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_duplicate_entry_rejected(self):
        self.build(duplicate=True)
        with self.assertRaises(ValueError):
            self.inspect()


if __name__ == "__main__":
    unittest.main()
