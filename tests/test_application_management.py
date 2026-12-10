"""Heimdall user-session application management tests."""

import json
import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

import heimdall


class ApplicationManagementTest(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        executable = Path(temporary.name) / "nord-user-api"
        executable.touch()
        executable.chmod(0o755)

        locations = patch.object(
            heimdall,
            "USER_API_LOCATIONS",
            (executable,)
        )

        locations.start()
        self.addCleanup(locations.stop)

        caller = patch.object(
            heimdall,
            "assert_user_session"
        )

        caller.start()
        self.addCleanup(caller.stop)

        runner = patch.object(
            heimdall.subprocess,
            "run"
        )

        self.runner = runner.start()
        self.addCleanup(runner.stop)

    def respond(self, result, ok=True, code=0, version=1):
        self.runner.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=code,
            stdout=json.dumps({
                "version": version,
                "ok": ok,
                "result": result,
                "error": "Request rejected."
            }),
            stderr=""
        )

    def test_discovery(self):
        applications = [{
            "id": "nord.editor",
            "name": "Editor",
            "status": "installed",
            "runtime_available": True,
        }]

        self.respond(applications)

        self.assertEqual(
            heimdall.discover_applications(),
            applications
        )

        request = json.loads(
            self.runner.call_args.kwargs["input"]
        )

        self.assertEqual(request, {
            "version": 1,
            "operation": "applications.discover"
        })

    def test_empty_catalog(self):
        self.respond([])
        self.assertEqual(
            heimdall.discover_applications(), []
        )

    def test_provisioning(self):
        result = {
            "application": "nord.editor",
            "status": "provisioned"
        }

        self.respond(result)

        self.assertEqual(
            heimdall.provision_application("nord.editor"),
            result
        )

        request = json.loads(
            self.runner.call_args.kwargs["input"]
        )

        self.assertEqual(request, {
            "version": 1,
            "operation": "applications.provision",
            "application": "nord.editor"
        })

    def test_idempotent_provisioning(self):
        self.respond({
            "application": "nord.editor",
            "status": "already_registered"
        })

        self.assertEqual(
            heimdall.provision_application(
                "nord.editor"
            )["status"],
            "already_registered"
        )

    def test_invalid_identity(self):
        with self.assertRaises(ValueError):
            heimdall.provision_application("../editor")

        self.runner.assert_not_called()

    def test_failed_request(self):
        self.respond(None, ok=False, code=1)

        with self.assertRaises(ValueError):
            heimdall.discover_applications()

    def test_incompatible_api_version(self):
        self.respond([], version=2)

        with self.assertRaises(ValueError):
            heimdall.discover_applications()

    def test_malformed_response(self):
        self.runner.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="not JSON",
            stderr=""
        )

        with self.assertRaises(ValueError):
            heimdall.discover_applications()

    def test_invalid_catalog(self):
        self.respond([{"id": "nord.editor"}])

        with self.assertRaises(ValueError):
            heimdall.discover_applications()

    def test_wrong_provisioned_identity(self):
        self.respond({
            "application": "nord.other",
            "status": "provisioned"
        })

        with self.assertRaises(ValueError):
            heimdall.provision_application("nord.editor")

    def test_missing_user_api(self):
        with patch.object(
            heimdall, "USER_API_LOCATIONS", ()
        ):
            with self.assertRaises(ValueError):
                heimdall.discover_applications()

        self.runner.assert_not_called()

    def test_privileged_caller_rejected(self):
        with patch.object(
            heimdall,
            "assert_user_session",
            side_effect=ValueError("Administrative caller.")
        ):
            with self.assertRaises(ValueError):
                heimdall.provision_application("nord.editor")

        self.runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
