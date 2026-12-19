"""Signed native application integration, always in a disposable, non-root store."""

import fcntl
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from application_installation import install_native_application
from nord_thor.builder import build_package, sign_package
from nord_thor.inventory import PackageInventory
from nord_thor.native_dependencies import RUNTIME
from nord_thor.publication import publish_committed_application
from nord_user_api.api import UserAPI
from nord_user_api.confined_session import run_confined_session
from nord_user_api.publication import PublicationError
from nord_user_api.publisher import verify_published
from nord_user_api.runtime import application_data
from nord_thor.trust import PublisherTrustPolicy


LIVE = os.environ.get("NORD_DEPENDENCY_LIVE") == "1"
SONAME = "libnord_development_probe.so.1"
APPS = ["probe-editor", "probe-viewer", "probe-next"]
LIBRARIES = ["probe-lib", "probe-extra"]
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}
LAUNCH = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
extern int nord_probe_value(void);
int main(void) {
    if (getenv("LD_LIBRARY_PATH") || getenv("LD_PRELOAD")) return 10;
    if (nord_probe_value() != EXPECTED) return 11;
    if (access("/app/Contents/Runtime/Dependencies/lock.json", R_OK) != 0) return 12;
    if (access("/ApplicationSpace", F_OK) == 0) return 13;
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return 14;
    char line[2048];
    int found = 0;
    while (fgets(line, sizeof line, maps))
        if (strstr(line, "/app/Contents/Runtime/Dependencies/lib/libnord_development_probe.so.1"))
            found = 1;
    fclose(maps);
    if (!found) return 15;
    FILE *out = fopen("/data/probe-version", "wx");
    if (!out) return 16;
    fprintf(out, "%d", nord_probe_value());
    return fclose(out) != 0;
}
"""


def compile_c(source, target, *flags):
    subprocess.run(
        ["/usr/bin/cc", "-x", "c", "-", "-x", "none", "-o", target, *flags],
        input=source, text=True, env={**ENV, "TMPDIR": str(target.parent)}, check=True,
    )


class NativePublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = self.root / "store"
        self.store.mkdir(mode=0o700)
        self.key, self.pem = self.root / "key", self.root / "public"
        for args in (["genpkey", "-algorithm", "ED25519", "-out", self.key],
                     ["pkey", "-in", self.key, "-pubout", "-out", self.pem]):
            subprocess.run(["/usr/bin/openssl", *args], check=True, capture_output=True)
        fingerprint = hashlib.sha256(subprocess.check_output([
            "/usr/bin/openssl", "pkey", "-pubin", "-in", self.pem, "-outform", "DER",
        ])).hexdigest()
        self.policy = PublisherTrustPolicy({
            "formatVersion": 2, "publishers": {"dev-studio": {"grants": [
                {"type": "application", "keys": [fingerprint],
                 "packages": APPS, "applications": APPS},
                {"type": "library", "keys": [fingerprint],
                 "packages": LIBRARIES, "applications": []},
            ]}},
        })
        # Match Heimdall's development-store fixture. The caller owns the
        # temporary tree. Production ownership requirements are unchanged.
        trust = patch("nord_user_api.backends._TRUSTED_UID", os.geteuid())
        trust.start()
        self.addCleanup(trust.stop)
        self.clones = []
        original = fcntl.ioctl

        def record_clone(dst, request, src, *args):
            if request != 0x40049409:
                return original(dst, request, src, *args)
            self.clones.append((os.fstat(src).st_ino, os.fstat(dst).st_ino))
            if LIVE:
                return original(dst, request, src)
            # Portable tests only. No copy fallback in the implementation.
            with os.fdopen(os.dup(src), "rb") as reader, os.fdopen(os.dup(dst), "wb") as writer:
                shutil.copyfileobj(reader, writer)
            os.lseek(src, 0, os.SEEK_SET)
            return 0

        ioctl = patch("fcntl.ioctl", new=record_clone)
        ioctl.start()
        self.addCleanup(ioctl.stop)
        self.lib = self.library("1")
        self.editor = self.application(APPS[0], "1")

    def package(self, name, version, payload, deps):
        archive = payload.parent / (name + ".npkg")
        build_package({
            "formatVersion": 1, "package": name, "version": version,
            "environment": "nordos", "architecture": "x86_64", "publisher": "dev-studio",
            "type": "application" if name in APPS else "library",
            "applications": [name] if name in APPS else [], "dependencies": deps,
        }, payload, archive)
        signed = sign_package(archive, self.key)
        return archive, Path(signed["signature"]), self.pem, "dev-studio"

    def library(self, version, name="probe-lib", broken=False):
        folder = self.root / (name + version) / "payload/lib"
        folder.mkdir(parents=True)
        if broken:
            (folder / SONAME).write_bytes(b"not a shared object")
        else:
            compile_c("int nord_probe_value(void) { return " + version + "; }",
                      folder / SONAME, "-fPIC", "-shared", "-Wl,-soname," + SONAME)
        return self.package(name, version, folder.parent, {})

    def application(self, name, version, *, reserved=False, extra=False):
        payload = self.root / name / "payload"
        contents = payload / (name + ".app") / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "Info.plist").write_bytes(plistlib.dumps({
            "TypewriterID": name, "CFBundleDisplayName": name,
            "CFBundleShortVersionString": "1",
            "TypewriterExecution": {"environment": "nordos", "architecture": "amd64"},
            "NordOSRuntimeProfile": "isolated-v1",
        }))
        if reserved:
            occupied = contents.parent / RUNTIME
            occupied.mkdir(parents=True)
            (occupied / "lock.json").write_bytes(b"unauthorized")
        compile_c(LAUNCH, contents / "MacOS/launch", "-DEXPECTED=" + version,
                  self.root / ("probe-lib" + version) / "payload/lib" / SONAME,
                  "-Wl,--enable-new-dtags,-rpath,$ORIGIN/../Runtime/Dependencies/lib")
        dependencies = {"probe-lib": version}
        if extra:
            dependencies["probe-extra"] = "1"
        return self.package(name, "1", payload, dependencies)

    def install(self, app, libraries, approve=True):
        self.review = None

        def publication(review):
            self.review = review
            return approve

        return install_native_application(
            app, libraries, self.store, self.policy, "x86_64",
            approve_installation=lambda r: r["publisherPolicyVerified"] is True,
            approve_publication=publication,
        )

    def verify(self, result, version):
        self.assertEqual(result["state"], "completed", result.get("error"))
        self.assertFalse(result["systemInstallationAuthorized"])
        self.assertTrue(result["userProvisioned"])
        published = result["publication"]
        root = Path(published["publication"])
        receipt = verify_published(root, owner=os.geteuid())
        lock = (root / RUNTIME / "lock.json").read_bytes()
        approval = self.review["dependencyEnvironment"]
        self.assertEqual(approval["lockSha256"], hashlib.sha256(lock).hexdigest())
        self.assertEqual(approval["receiptSha256"], result["receiptSha256"])
        self.assertEqual(approval["libraries"], json.loads(lock)["libraries"])
        self.assertEqual(approval["libraries"][0]["version"], version)
        self.assertEqual(receipt["approved_sha256"], self.review["publicationSha256"])
        filename = root / RUNTIME / "lib" / SONAME
        source = self.store / "objects" / approval["libraries"][0]["artifactSha256"] / "payload/lib" / SONAME
        self.assertEqual(source.read_bytes(), filename.read_bytes())
        self.assertNotEqual(source.stat().st_ino, filename.stat().st_ino)
        # Require a continuous chain from the retained file to the published
        # library, catching a plain copy inside either snapshot operation.
        reached = {source.stat().st_ino}
        for src, dst in self.clones:
            if src in reached:
                reached.add(dst)
        self.assertIn(filename.stat().st_ino, reached)
        api = UserAPI(home=published["userSpace"], application_space=published["applicationSpace"])
        identifier = result["application"]
        app = api.information(identifier)
        self.assertEqual(Path(app["payload"]), root)
        self.assertFalse(any(p.is_file() and p.stat().st_mode & 0o111
                             for p in (api.home / "Applications").rglob("*")))
        launcher = api.backends["nordos"].resolve(app)
        # Inspect only this test's compiled app, with a clean loader environment.
        listing = subprocess.check_output(
            ["/lib64/ld-linux-x86-64.so.2", "--list", launcher], text=True, env=ENV,
        )
        match = next(line for line in listing.splitlines() if SONAME + " => " in line)
        resolved = match.split(" => ", 1)[1].rsplit(" (", 1)[0]
        self.assertTrue(filename.samefile(resolved))
        return api, identifier, filename

    def three_apps(self):
        viewer = self.application(APPS[1], "1")
        first = self.install(self.editor, [self.lib])
        a = self.verify(first, "1")
        shutil.rmtree(self.lib[0].parent)
        shutil.rmtree(self.store / "staging" / first["transaction"])
        second = self.install(viewer, [])
        b = self.verify(second, "1")
        self.assertEqual(second["installation"]["reuseCount"], 1)
        updated = self.library("2")
        third = self.install(self.application(APPS[2], "2"), [updated])
        c = self.verify(third, "2")
        self.assertEqual(len(PackageInventory(self.store / "inventory.sqlite3").installed("probe-lib")), 2)
        self.assertEqual(len({f.stat().st_ino for _, _, f in (a, b, c)}), 3)
        self.assertEqual(a[2].read_bytes(), b[2].read_bytes())
        self.assertNotEqual(a[2].read_bytes(), c[2].read_bytes())
        return [a, b, c]

    def test_two_versions_private_loader_paths_and_tamper_rejection(self):
        a, b, c = self.three_apps()
        a[2].chmod(0o644)
        a[2].write_bytes(c[2].read_bytes())
        a[2].chmod(0o555)
        with self.assertRaises(PublicationError):
            verify_published(a[2].parents[4], owner=os.geteuid())
        self.assertNotIn(a[1], a[0].applications())
        self.assertIn(b[1], b[0].applications())

    @unittest.skipUnless(LIVE, "Requires real reflinks and NordOS Kernel API confinement")
    def test_live_confined_versions(self):
        for (api, identifier, _), version in zip(self.three_apps(), ("1", "1", "2")):
            app = api.information(identifier)
            backend = api.backends["nordos"]
            payload = Path(app["payload"])
            launcher = backend.resolve(app).relative_to(payload)
            data = application_data(api.home, identifier)
            code = run_confined_session(api, backend.kernel_api, identifier, payload, launcher, data)
            self.assertEqual(code, 0, identifier)
            self.assertEqual((data / "probe-version").read_text(), version)
            print(f"PASS  {identifier} used private {SONAME} version {version} in /app", flush=True)

    def test_denial_retry_and_mismatched_receipt(self):
        first = self.install(self.editor, [self.lib], approve=False)
        self.assertEqual(first["failedPhase"], "publication")
        self.assertFalse(first["userProvisioned"])
        self.assertFalse(list(self.store.rglob("published-*.app")))
        second = self.install(self.application(APPS[1], "1"), [])
        self.verify(second, "1")
        with self.assertRaisesRegex(ValueError, "approved root"):
            publish_committed_application(
                self.store, APPS[0], "1", "x86_64", self.policy,
                approve=lambda r: True, dependency_commit=second["installation"],
            )
        retried = self.install(self.editor, [])
        self.verify(retried, "1")
        self.assertEqual(retried["installation"]["installedCount"], 0)

    def assert_blocked(self, result, reason):
        self.assertEqual(result["failedPhase"], "publication")
        self.assertIn(reason, result["error"])
        self.assertFalse(result["userProvisioned"])
        self.assertFalse(list(self.store.rglob("published-*.app")))
        self.assertFalse(list(self.store.rglob("*.nord")))

    def test_rejects_duplicate_library_filenames(self):
        extra = self.library("1", name="probe-extra")
        app = self.application(APPS[1], "1", extra=True)
        self.assert_blocked(self.install(app, [self.lib, extra]), "Conflicting private")

    def test_rejects_reserved_directory(self):
        app = self.application(APPS[1], "1", reserved=True)
        self.assert_blocked(self.install(app, [self.lib]), "reserved dependency")

    def test_rejects_invalid_library(self):
        app = self.application(APPS[1], "1", extra=True)
        invalid = self.library("1", name="probe-extra", broken=True)
        self.assert_blocked(self.install(app, [self.lib, invalid]), "ELF shared object")

    def test_snapshot_clone_failure_leaves_no_registration(self):
        with patch("nord_user_api.publisher._clone_snapshot_file",
                   side_effect=OSError("clone failed")):
            self.assert_blocked(self.install(self.editor, [self.lib]), "clone failed")
