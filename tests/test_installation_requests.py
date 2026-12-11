import os
import socket
import tempfile
import unittest

from pathlib import Path

from installation_requests import (
    RequestError,
    enqueue,
    peer_identity,
    validate_request,
)


class InstallationRequestTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.queue = Path(temporary.name)

        self.request = {
            "version": 1,
            "operation": "applications.install",
            "package": "nord-write.npkg",
            "publisher": "nord-software",
        }

    def test_request_does_not_authorize_installation(self):
        result = enqueue(self.queue, 1000, self.request)

        self.assertEqual(result["state"], "pending")
        self.assertFalse(result["installationAuthorized"])
        self.assertEqual(result["uid"], 1000)

    def test_spoofed_identity_rejected(self):
        with self.assertRaises(RequestError):
            validate_request({
                **self.request,
                "uid": 0,
            })

    def test_spoofed_approval_rejected(self):
        with self.assertRaises(RequestError):
            validate_request({
                **self.request,
                "installationAuthorized": True,
            })

    def test_path_traversal_rejected(self):
        with self.assertRaises(RequestError):
            validate_request({
                **self.request,
                "package": "../editor.npkg",
            })

    def test_duplicate_request_is_idempotent(self):
        first = enqueue(self.queue, 1000, self.request)
        second = enqueue(self.queue, 1000, self.request)

        self.assertEqual(first, second)

    def test_user_queue_limit(self):
        for index in range(4):
            enqueue(
                self.queue,
                1000,
                {
                    **self.request,
                    "package": f"app{index}.npkg",
                },
            )

        with self.assertRaises(RequestError):
            enqueue(self.queue, 1000, self.request)

    def test_root_request_rejected(self):
        with self.assertRaises(RequestError):
            enqueue(self.queue, 0, self.request)

    def test_peer_identity_from_kernel(self):
        first, second = socket.socketpair()

        with first, second:
            pid, uid, gid = peer_identity(first)

            self.assertEqual(uid, os.getuid())
            self.assertEqual(gid, os.getgid())
            self.assertEqual(pid, os.getpid())

    def test_insecure_queue_rejected(self):
        self.queue.chmod(0o777)

        with self.assertRaises(RequestError):
            enqueue(self.queue, 1000, self.request)


if __name__ == "__main__":
    unittest.main()
