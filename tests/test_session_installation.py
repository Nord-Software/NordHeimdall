"""Queue identity, installation authority and the user-side handoff."""

import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import request_review
import system_installation
from installation_requests import RequestError, enqueue
from system_installation import InstallationError, install_for_session, provision_for_session


class SessionInstallationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.queue = Path(directory.name)
        self.account = SimpleNamespace(
            pw_name="tester", pw_uid=1000, pw_gid=2000, pw_dir="/UserSpace/Home/tester"
        )
        self.package = "editor.npkg"
        self.publisher = "nord"
        self.channel = Mock()
        self.channel.fileno.return_value = 13
        self.request = enqueue(self.queue, 1000, {
            "version": 1, "operation": "applications.install",
            "package": self.package, "publisher": self.publisher,
        })["request"]
        self.result = {
            "state": "published", "systemInstallationAuthorized": True,
            "publicationConfirmed": True, "application": "nord-editor",
            "publication": {"state": "published", "application": "nord-editor"},
        }

    def test_review_of_another_session_is_refused_before_installation(self):
        install = Mock()
        with self.assertRaisesRegex(RequestError, "another session"):
            request_review.resolve_request(
                self.queue, self.request, "review", install, expected_uid=1001
            )
        install.assert_not_called()

    def session(self, *, owner=0, records=(), accounts=None):
        channel = MagicMock()
        channel.family = socket.AF_UNIX
        channel.getsockopt.return_value = socket.SOCK_SEQPACKET
        channel.getsockname.return_value = channel.getpeername.return_value = ""
        channel.__enter__.return_value = channel
        poll = [([], [], []), ([], [], []), ([channel], [], [])]
        with patch.object(request_review, "QUEUE", self.queue), \
                patch("request_review.os.geteuid", return_value=0), \
                patch("request_review.pwd.getpwuid", side_effect=accounts, return_value=self.account), \
                patch("request_review.socket.socket", return_value=channel), \
                patch("request_review.peer_identity", return_value=(42, owner, 0)), \
                patch("request_review.select.select", side_effect=poll), \
                patch("request_review.pending_requests", return_value=records) as pending, \
                patch("request_review.review_session_request") as review:
            try:
                request_review.review_session(1000, 13)
            finally:
                review.assert_not_called()
        return pending

    def test_idle_session_scans_unchanged_queue_only_once(self):
        pending = self.session(records=[{"uid": 1001, "state": "pending"}])
        pending.assert_called_once_with()

    def test_untrusted_review_channel_rejected(self):
        with self.assertRaisesRegex(RequestError, "authorization channel"):
            self.session(owner=1000)

    def test_reassigned_session_is_stopped_before_review(self):
        with self.assertRaisesRegex(RequestError, "identity changed"):
            self.session(
                records=[{"uid": 1000, "state": "pending"}],
                accounts=[self.account, SimpleNamespace(pw_uid=1000, pw_name="other")],
            )

    def resolve(self, installer, provision):
        return request_review.resolve_request(
            self.queue, self.request, "review", installer, expected_uid=1000, provision=provision
        )

    def test_failed_review_never_provisions(self):
        provision = Mock()
        result = self.resolve(Mock(side_effect=InstallationError("Denied")), provision)
        self.assertEqual(result["state"], "failed")
        provision.assert_not_called()

    def test_exit_code_is_not_a_verified_application(self):
        provision = Mock()
        result = self.resolve(Mock(return_value=0), provision)
        self.assertEqual(result["state"], "failed")
        provision.assert_not_called()

    def test_publication_is_recorded_even_if_provisioning_fails(self):
        provision = Mock(side_effect=OSError("Home unavailable"))
        result = self.resolve(Mock(return_value="nord-editor"), provision)
        provision.assert_called_once_with("nord-editor")
        self.assertEqual(result["state"], "published")
        self.assertTrue(result["installationAuthorized"])
        self.assertFalse(result["userProvisioned"])
        with self.assertRaises(RequestError):
            self.resolve(Mock(), provision)

    def test_provision_once_after_successful_publication(self):
        provision = Mock(return_value=True)
        result = self.resolve(Mock(return_value="nord-editor"), provision)
        self.assertEqual(result["application"], "nord-editor")
        self.assertTrue(result["userProvisioned"])
        provision.assert_called_once_with("nord-editor")

    def install(self):
        return install_for_session(
            self.package, self.publisher, self.account, self.channel
        )

    @patch("system_installation.os.geteuid", return_value=0)
    @patch("system_installation.Path.is_file", return_value=True)
    @patch("system_installation.subprocess.run")
    def test_only_the_private_channel_reaches_thor(self, run, *_):
        run.return_value = subprocess.CompletedProcess([], 0, json.dumps(self.result))
        self.assertEqual(self.install(), "nord-editor")
        self.assertEqual(run.call_args.args[0][-3:], ["--protected-session", "1000", "13"])
        self.assertEqual(run.call_args.kwargs["pass_fds"], (13,))
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)

    @patch("system_installation.os.geteuid", return_value=0)
    @patch("system_installation.Path.is_file", return_value=True)
    @patch("system_installation.subprocess.run")
    def test_partial_or_inconsistent_publications_are_rejected(self, run, *_):
        for change in (
            {"state": "committed"}, {"publicationConfirmed": False},
            {"systemInstallationAuthorized": False}, {"application": "other-app"},
            {"publication": None},
        ):
            run.return_value = subprocess.CompletedProcess(
                [], 0, json.dumps({**self.result, **change})
            )
            with self.assertRaises(InstallationError):
                self.install()

    @patch("system_installation.os.geteuid", return_value=0)
    @patch("system_installation.subprocess.run")
    def test_pointer_is_created_as_the_session_user_with_no_channel(self, run, *_):
        run.return_value = subprocess.CompletedProcess([], 0)
        with patch.object(system_installation.pwd, "getpwuid", return_value=self.account):
            self.assertTrue(provision_for_session(self.account, "nord-editor"))
        self.assertEqual(run.call_args.args[0], [
            "/usr/bin/heimdall", "provision-application", "nord-editor"
        ])
        options = run.call_args.kwargs
        self.assertEqual(options["user"], 1000)
        self.assertEqual(options["group"], 2000)
        self.assertEqual(options["env"]["HOME"], self.account.pw_dir)
        self.assertEqual(options["extra_groups"], [])
        self.assertNotIn("pass_fds", options)
