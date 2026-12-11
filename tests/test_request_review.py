import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock

from installation_requests import RequestError, enqueue
from request_review import resolve_request


class RequestReviewTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.queue = Path(directory.name)

        self.request = {
            "version": 1,
            "operation": "applications.install",
            "package": "editor.npkg",
            "publisher": "nord-software",
        }

        self.record = enqueue(
            self.queue, 1000, self.request
        )

        self.identifier = self.record["request"]
        self.installer = Mock(return_value=0)

    def resolve(self, decision="review"):
        return resolve_request(
            self.queue,
            self.identifier,
            decision,
            self.installer,
        )

    def test_successful_publication(self):
        result = self.resolve()

        self.assertEqual(result["state"], "published")
        self.assertTrue(result["installationAuthorized"])

        self.installer.assert_called_once_with(
            "editor.npkg", "nord-software"
        )

    def test_denial_never_invokes_installer(self):
        result = self.resolve("deny")

        self.assertEqual(result["state"], "denied")
        self.assertFalse(result["installationAuthorized"])
        self.installer.assert_not_called()

    def test_failed_installation(self):
        self.installer.return_value = 1

        result = self.resolve()

        self.assertEqual(result["state"], "failed")
        self.assertIsNone(result["installationAuthorized"])

    def test_installer_exception(self):
        self.installer.side_effect = OSError("Unavailable")

        result = self.resolve()

        self.assertEqual(result["state"], "failed")
        self.assertIsNone(result["installationAuthorized"])

    def test_duplicate_processing_rejected(self):
        self.resolve()

        with self.assertRaises(RequestError):
            self.resolve()

        self.installer.assert_called_once()

    def test_denied_request_cannot_be_reviewed(self):
        self.resolve("deny")

        with self.assertRaises(RequestError):
            self.resolve()

        self.installer.assert_not_called()

    def test_terminal_request_releases_queue_capacity(self):
        self.resolve("deny")

        new = enqueue(
            self.queue, 1000, self.request
        )

        self.assertNotEqual(
            new["request"], self.identifier
        )

    def test_invalid_request_identity(self):
        with self.assertRaises(RequestError):
            resolve_request(
                self.queue,
                "../invalid",
                "review",
                self.installer,
            )

        self.installer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
