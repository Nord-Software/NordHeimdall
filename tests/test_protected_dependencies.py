"""Run Thor's administrative transaction engine in a disposable non-root fixture."""
from contextlib import nullcontext
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

import test_dependency_publication as native
from nord_thor import system_install as admin
from nord_thor.approval import decision_response
from nord_thor.graphical_consent import transaction_metadata
from nord_thor.inventory import PackageInventory
from nord_thor.native_dependencies import RUNTIME
from nord_thor.removal_transaction import _remove_application
from nord_thor.trust import PublisherTrustPolicy
from nord_user_api import notifications, package_cli, publisher
from nord_user_api.api import UserAPI

EDITOR, VIEWER, NEXT = native.APPS


class ProtectedDependencyTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() == 0:
            self.skipTest("Caller-owned temporary fixtures only")
        fixture = native.NativePublicationTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = fixture
        self.inbox = fixture.store / "Inbox"
        self.staging = fixture.store / "Staging"
        self.space = fixture.root / "ApplicationSpace"
        self.apps = self.space / "NordOS/Applications"
        self.snapshots = fixture.root / "Transactions"
        self.retired = self.snapshots / "Retired"
        self.home = fixture.root / "UserSpace"
        for path in (self.inbox, self.staging, self.apps, self.snapshots, self.retired, self.home):
            path.mkdir(mode=0o700, parents=True)
        self.inventory = PackageInventory(fixture.store / "inventory.sqlite3")
        self.api = UserAPI(home=self.home, application_space=self.space)
        self.policy = fixture.policy
        self.reviews = []
        self.deny = None
        shutil.copyfile(fixture.pem, self.inbox / "publisher.pem")
        self.put(fixture.editor, self.inbox / (EDITOR + ".npkg"))
        self.lib = self.inbox / "Libraries/probe-lib/1/x86_64.npkg"
        self.put(fixture.lib, self.lib)

        # Substitute only the fixture's owner, authority paths and system services.
        # The disposable guest test uses the real root checks and locks.
        def fixture_input(path):
            if not path.lstat().st_uid == os.geteuid() or not path.is_file() or path.is_symlink():
                raise ValueError("Untrusted fixture input")
            return path

        self.enterContext(patch.multiple(
            admin, SYSTEM_STORE=fixture.store, INBOX=self.inbox, STAGING=self.staging,
            require_administrator=lambda: None, protected_input=fixture_input,
            load_system_policy=lambda: self.policy))
        self.enterContext(patch.object(publisher, "protected_directory", lambda *a, **kw: None))
        self.enterContext(patch.multiple(
            package_cli, SPACE=self.space, APPLICATIONS=self.apps, TRANSACTIONS=self.snapshots,
            RETIRED=self.retired, transaction_lock=nullcontext, verify_authority_paths=lambda: None,
            publish_snapshot=partial(publisher.publish_snapshot, owner=os.geteuid()),
            verify_published=partial(publisher.verify_published, owner=os.geteuid())))
        self.enterContext(patch.object(notifications, "notify_catalog", return_value={"revision": "test"}))

    def put(self, inputs, dest):
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        for parent in dest.parents:
            if parent == self.inbox:
                break
            parent.chmod(0o700)
        shutil.copyfile(inputs[0], dest)
        shutil.copyfile(inputs[1], str(dest) + ".sig")

    def provider(self, challenge):
        self.reviews.append(challenge)
        return decision_response(challenge, challenge["operation"] != self.deny)

    def install(self, name=EDITOR):
        self.reviews.clear()
        return admin.install_system_application(name + ".npkg", "dev-studio",
                                                approval_provider=self.provider)

    def active(self, name):
        return self.apps / ("published-" + name + ".app")

    def provision(self, app, op="provision"):
        self.api.request({"version": 1, "operation": "applications." + op, "application": app})

    def remove(self):
        return _remove_application(self.f.store, self.apps, self.snapshots, EDITOR, "1",
                                   "x86_64", self.policy, provider=self.provider)

    def published(self, app, action):
        result = self.install(app)
        self.assertEqual(result["state"], "published", result)
        self.assertFalse(result["userProvisioned"])
        self.assertEqual([c["operation"] for c in self.reviews], ["install", "publish"])
        first, second = (c["review"] for c in self.reviews)
        item, root = first["plan"]["packages"]
        self.assertEqual((item["action"], root["package"]), (action, app))
        details = second["dependencyEnvironment"]
        self.assertEqual(first["receiptSha256"], details["receiptSha256"])
        lock = (self.active(app) / RUNTIME / "lock.json").read_bytes()
        self.assertEqual(hashlib.sha256(lock).hexdigest(), details["lockSha256"])
        self.assertEqual(json.loads(lock)["libraries"], details["libraries"])
        self.assertEqual(details["libraries"][0]["artifactSha256"], item["artifactSha256"])
        self.assertEqual(result["publication"]["sha256"], second["publicationSha256"])
        for challenge in self.reviews:
            with self.assertRaises(ValueError):
                transaction_metadata(challenge)
        self.provision(app)
        pointer = Path(self.api.information(app)["reference"])
        self.assertEqual(pointer.suffix, ".nord")
        self.assertFalse(pointer.stat().st_mode & 0o111)

    def test_shared_version_survives_removal_and_unprovision(self):
        self.published(EDITOR, "install")
        shutil.rmtree(self.inbox / "Libraries")
        self.put(self.f.application(VIEWER, "1"), self.inbox / (VIEWER + ".npkg"))
        self.published(VIEWER, "reuse")
        v2 = self.f.library("2")
        self.put(v2, self.lib.parent.parent / "2/x86_64.npkg")
        self.put(self.f.application(NEXT, "2"), self.inbox / (NEXT + ".npkg"))
        self.published(NEXT, "install")
        self.assertEqual(len(self.inventory.installed()), 5)
        self.deny = "remove"
        with self.assertRaises(ValueError):
            self.remove()
        self.assertTrue(self.active(EDITOR).exists())
        self.deny = None
        self.assertEqual(self.remove()["state"], "removed")
        self.provision(EDITOR, "unprovision")
        self.assertEqual(set(self.api.applications()), {VIEWER, NEXT})
        self.assertEqual(len(self.inventory.installed("probe-lib")), 2)
        for name, version in ((VIEWER, "1"), (NEXT, "2")):
            lock = json.loads((self.active(name) / RUNTIME / "lock.json").read_bytes())
            self.assertEqual(lock["libraries"][0]["version"], version)

    def test_deny_install_then_deny_publish_then_reuse(self):
        self.deny = "install"
        with self.assertRaisesRegex(ValueError, "denied"):
            self.install()
        self.assertFalse(self.inventory.installed())
        self.deny = "publish"
        result = self.install()
        self.assertEqual(result["state"], "committed", result)
        self.assertIn("denied", result["error"])
        self.assertFalse(self.active(EDITOR).exists())
        self.assertFalse(self.api.applications())
        self.deny = None
        shutil.rmtree(self.inbox / "Libraries")
        self.published(EDITOR, "reuse")

    def test_missing_wrong_version_and_bad_signature(self):
        self.lib.unlink()
        with self.assertRaisesRegex(ValueError, "Missing signed"):
            self.install()
        self.put(self.f.library("2"), self.lib)
        with self.assertRaisesRegex(ValueError, "identity"):
            self.install()
        self.put(self.f.lib, self.lib)
        self.lib.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.reviews or self.inventory.installed())

    def test_symlink_or_public_directory(self):
        directory = self.lib.parent
        directory.chmod(0o755)
        with self.assertRaises(ValueError):
            self.install()
        directory.chmod(0o700)
        directory.rename(directory.with_name("original"))
        directory.symlink_to("original")
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.reviews or self.inventory.installed())

    def test_legacy_grant_does_not_authorize_libraries(self):
        from nord_thor.authentication import verify_package
        key = verify_package(*self.f.lib)["publisherKeySha256"]
        self.policy = PublisherTrustPolicy({"formatVersion": 1, "publishers": {"dev-studio": {
            "keys": [key], "packages": [EDITOR, "probe-lib"], "applications": [EDITOR]}}})
        with self.assertRaisesRegex(ValueError, "explicit library grant"):
            self.install()
        self.assertFalse(self.reviews or self.inventory.installed())

    def test_reuse_tampering_prevents_second_commit_and_removal(self):
        self.published(EDITOR, "install")
        record, = self.inventory.installed("probe-lib")
        path = self.f.store / "objects" / record["artifactSha256"] / "payload/lib" / native.SONAME
        path.chmod(0o644)
        path.write_bytes(b"damaged")
        path.chmod(0o444)
        self.put(self.f.application(VIEWER, "1"), self.inbox / (VIEWER + ".npkg"))
        with self.assertRaises(ValueError):
            self.install(VIEWER)
        self.assertFalse(self.inventory.installed(VIEWER))
        with self.assertRaises(ValueError):
            self.remove()
        self.assertTrue(self.active(EDITOR).exists())

    def test_clone_failure_never_publishes(self):
        with patch("nord_thor.native_dependencies._reflink", side_effect=OSError("clone failed")):
            result = self.install()
        self.assertEqual(result["failedPhase"], "publication")
        self.assertIn("clone failed", result["error"])
        self.assertEqual([c["operation"] for c in self.reviews], ["install"])
        self.assertFalse(self.active(EDITOR).exists())
        self.assertEqual(list(self.snapshots.iterdir()), [self.retired])

    def test_transitive_dependency_resolution(self):
        extra = self.f.root / "additional/payload/lib"
        extra.mkdir(parents=True)
        shutil.copyfile(self.f.root / "probe-lib1/payload/lib" / native.SONAME, extra / "libextra.so.1")
        self.put(self.f.package("probe-extra", "1", extra.parent, {}),
                 self.inbox / "Libraries/probe-extra/1/x86_64.npkg")
        parent = self.f.root / "replacement/payload"
        shutil.copytree(self.f.root / "probe-lib1/payload", parent)
        self.put(self.f.package("probe-lib", "1", parent, {"probe-extra": "1"}), self.lib)
        result = self.install()
        self.assertEqual(result["state"], "published", result)
        lock = json.loads((self.active(EDITOR) / RUNTIME / "lock.json").read_bytes())
        self.assertEqual([item["package"] for item in lock["libraries"]], ["probe-extra", "probe-lib"])

    def test_standalone_application_still_publishes(self):
        payload = self.f.root / "standalone/payload"
        shutil.copytree(self.f.root / EDITOR / "payload", payload)
        self.put(self.f.package(EDITOR, "1", payload, {}), self.inbox / (EDITOR + ".npkg"))
        shutil.rmtree(self.inbox / "Libraries")
        result = self.install()
        self.assertEqual(result["state"], "published", result)
        self.assertFalse((self.active(EDITOR) / RUNTIME).exists())
        for review in self.reviews:
            self.assertEqual(transaction_metadata(review)[0], EDITOR)

    def test_changed_receipt_cannot_be_approved(self):
        commit = admin._commit_transaction

        def changed(*args, approve, **kwargs):
            def mutate(review):
                return approve(dict(review, receiptSha256="0" * 64))
            return commit(*args, approve=mutate, **kwargs)

        with patch.object(admin, "_commit_transaction", new=changed):
            with self.assertRaisesRegex(ValueError, "denied"):
                self.install()
        self.assertFalse(self.reviews or self.inventory.installed())

    def test_never_opens_unrequested_packages(self):
        (self.lib.parent / "other.npkg").write_bytes(b"unrelated input")
        self.published(EDITOR, "install")
        self.assertEqual(len(self.inventory.installed()), 2)

    def test_bad_library_never_claims_a_version(self):
        folder = self.f.root / "bad/payload/lib"
        folder.mkdir(parents=True)
        (folder / native.SONAME).write_bytes(b"invalid ELF")
        self.put(self.f.package("probe-lib", "1", folder.parent, {}), self.lib)
        with self.assertRaisesRegex(ValueError, "ELF"):
            self.install()
        self.assertFalse(self.inventory.installed())
        self.assertFalse(list(self.staging.iterdir()))
        self.put(self.f.lib, self.lib)
        self.published(EDITOR, "install")
        self.assertFalse(list(self.staging.iterdir()))

    def test_reuse_never_crosses_signing_keys(self):
        from nord_thor.authentication import verify_package
        self.published(EDITOR, "install")
        old_key = verify_package(*self.f.lib)["publisherKeySha256"]
        other = native.NativePublicationTests()
        self.addCleanup(other.doCleanups)
        other.setUp()
        viewer = other.application(VIEWER, "1")
        new_key = verify_package(*viewer)["publisherKeySha256"]
        self.policy = PublisherTrustPolicy({"formatVersion": 2, "publishers": {"dev-studio": {
            "grants": [
                {"type": "application", "keys": [new_key], "packages": [VIEWER], "applications": [VIEWER]},
                {"type": "application", "keys": [old_key], "packages": [EDITOR], "applications": [EDITOR]},
                {"type": "library", "keys": [old_key], "packages": ["probe-lib"], "applications": []},
            ]}}})
        self.put(viewer, self.inbox / (VIEWER + ".npkg"))
        shutil.copyfile(other.pem, self.inbox / "publisher.pem")
        shutil.rmtree(self.inbox / "Libraries")
        with self.assertRaisesRegex(ValueError, "signed by the application publisher"):
            self.install(VIEWER)
        self.assertFalse(self.reviews or self.inventory.installed(VIEWER))

    def test_protected_dialog_matches_signed_install_and_published_lock(self):
        from nord_thor.dependency_review import dependency_review
        from nord_thor.protected_authorization import request_packet
        self.published(EDITOR, "install")
        self.put(self.f.application(VIEWER, "1"), self.inbox / (VIEWER + ".npkg"))
        self.published(VIEWER, "reuse")
        first, final = self.reviews
        self.assertEqual(dependency_review(first).binding, dependency_review(final).binding)
        for challenge, action in ((first, "reuse"), (final, "private")):
            fields = request_packet(challenge, "reviewer").decode().split("\n")
            self.assertEqual(fields[0], "NORD-AUTH-REQUEST-3")
            self.assertEqual(fields[5], VIEWER)
            self.assertEqual(fields[12:16], ["1", action, "probe-lib", "1"])
            self.assertEqual(fields[16], self.inventory.installed("probe-lib")[0]["artifactSha256"])
