"""Exercise the single-request path with a private queue, socketpair and fake identities."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from installation_requests import RequestError, enqueue, validate_request
import request_review as review
import system_installation as system


class SeparateAdminTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.queue = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.data = dict(version=1, operation="applications.install", package="editor.npkg", publisher="nord")
        self.item = enqueue(self.queue, 1000, self.data)
        self.other = enqueue(self.queue, 1000, {**self.data, "package": "other.npkg"})
        self.user = SimpleNamespace(pw_name="desktop", pw_uid=1000, pw_gid=1000, pw_dir="/UserSpace/Home/desktop")
        self.admin = SimpleNamespace(pw_name="approver", pw_uid=1001, pw_gid=116)
        self.groups = {"desktop": [1000, 115], "approver": [116]}
        client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.enter_context(client)
        self.fd = stack.enter_context(server).fileno()
        root = SimpleNamespace(**vars(os))
        root.geteuid = lambda: 0
        root.getgrouplist = lambda user, gid: self.groups[user]
        for module in (review, system):
            stack.enter_context(patch.object(module, "os", root))
        stack.enter_context(patch.object(review, "QUEUE", self.queue))
        self.peer = stack.enter_context(patch.object(review, "peer_identity", return_value=(10, 0, 0)))
        stack.enter_context(patch.object(review.grp, "getgrnam", side_effect=lambda name: SimpleNamespace(
            gr_gid={"nord-app-request": 115, "nord-admin": 116}[name])))
        self.by_uid = stack.enter_context(patch.object(review.pwd, "getpwuid",
            side_effect={1000: self.user, 1001: self.admin}.__getitem__))
        stack.enter_context(patch.object(review.pwd, "getpwnam", side_effect={
            "desktop": self.user, "approver": self.admin}.__getitem__))
        stack.enter_context(patch.object(system, "THOR_ADMIN", Path(__file__)))
        self.run = stack.enter_context(patch.object(system.subprocess, "run"))
        self.success = subprocess.CompletedProcess([], 0, json.dumps(dict(
            state="published", application="editor", publicationConfirmed=True,
            systemInstallationAuthorized=True, publication=dict(state="published", application="editor"))))
        self.run.return_value = self.success

    def delegated(self, item=None, admin=1001):
        return review.review_session(1000, os.dup(self.fd), request_id=(item or self.item)["request"],
                                     administrator_uid=admin)

    def record(self, item):
        return json.loads((self.queue / (item["request"] + ".json")).read_bytes())

    def test_pam_gets_admin_and_pointer_gets_requester_only(self):
        self.assertEqual(self.delegated(), 0)
        thor, pointer = self.run.call_args_list
        self.assertEqual(thor.args[0][-3:-1], ["--protected-session", "1001"])
        self.assertEqual(thor.kwargs["pass_fds"], (int(thor.args[0][-1]),))
        self.assertEqual(pointer.args[0], ["/usr/bin/heimdall", "provision-application", "editor"])
        self.assertEqual(pointer.kwargs["user"], 1000)
        self.assertEqual(pointer.kwargs["extra_groups"], [])
        self.assertNotIn("pass_fds", pointer.kwargs)
        item = self.record(self.item)
        self.assertEqual((item["uid"], item["reviewerUid"]), (1000, 1001))
        self.assertEqual(self.record(self.other), self.other)
        with self.assertRaises(RequestError):
            self.delegated()
        self.assertEqual(self.run.call_count, 2)

    def test_denial_never_provisions_or_reviews_another_request(self):
        self.run.return_value = subprocess.CompletedProcess([], 1)
        self.assertEqual(self.delegated(), 1)
        self.run.assert_called_once()
        self.assertEqual(self.record(self.item)["state"], "failed")
        self.assertEqual(self.record(self.other), self.other)

    def test_pointer_failure_is_not_success(self):
        self.run.side_effect = [self.success, subprocess.CompletedProcess([], 1)]
        self.assertEqual(self.delegated(), 1)
        self.assertIs(self.record(self.item)["userProvisioned"], False)

    def test_revoked_role_stops_user_handoff(self):
        def revoke(*args, **kwargs):
            self.groups["approver"] = []
            return self.success
        self.run.side_effect = revoke
        self.assertEqual(self.delegated(), 1)
        self.run.assert_called_once()
        self.assertIs(self.record(self.item)["userProvisioned"], False)

    def test_wrong_owner_or_untrusted_channel(self):
        item = enqueue(self.queue, 1002, self.data)
        with self.assertRaisesRegex(RequestError, "another session"):
            self.delegated(item)
        self.peer.return_value = (10, 1000, 1000)
        with self.assertRaisesRegex(RequestError, "channel"):
            self.delegated()
        self.run.assert_not_called()

    def test_missing_or_shared_authority_is_never_a_fallback(self):
        for identifier, uid in ((None, 1001), ("", 1001), (self.item["request"], None),
                                (self.item["request"], 0), (self.item["request"], 1000)):
            with self.assertRaises(RequestError):
                review.review_session(1000, self.fd, request_id=identifier, administrator_uid=uid)
        for user, groups in (("desktop", [1000]), ("desktop", [1000, 115, 116]), ("approver", [])):
            with patch.dict(self.groups, {user: groups}), self.assertRaises(RequestError):
                review.review_session(1000, self.fd, request_id=self.item["request"], administrator_uid=1001)
        self.run.assert_not_called()

    def test_request_cannot_nominate_an_administrator(self):
        for field in ("reviewerUid", "administrator", "uid", "request"):
            with self.assertRaises(RequestError):
                validate_request({**self.data, field: 1001})
