import json
import unittest

from types import SimpleNamespace
from unittest.mock import patch

import system_installation as system


class SystemRemovalTests(unittest.TestCase):

    def setUp(self):
        self.account = SimpleNamespace(
            pw_uid=1000,
            pw_gid=1000,
            pw_name="nordtest",
            pw_dir="/UserSpace/Home/nordtest",
        )

        self.result = {
            "state": "removed",
            "scope": "system-store",
            "operation": "remove",
            "package": "nord-write",
            "version": "1.0.0",
            "architecture": "x86_64",
            "application": "nord-write",
            "preserveUserData": True,
        }

        patches = (
            patch("system_installation.os.geteuid", return_value=0),
            patch("system_installation.sys.stdin.isatty", return_value=True),
            patch("system_installation.pwd.getpwnam", return_value=self.account),
            patch("system_installation.Path.is_file", return_value=True),
        )

        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def remove(self):
        return system.remove_application(
            "nord-write", "1.0.0", "nordtest"
        )

    def test_successful_removal(self):
        with (
            patch(
                "system_installation.subprocess.run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(self.result),
                ),
            ),
            patch(
                "system_installation.unprovision_for_session",
                return_value=True,
            ) as cleanup,
        ):
            result = self.remove()

            cleanup.assert_called_once_with(
                self.account, "nord-write"
            )

            self.assertTrue(result["userUnprovisioned"])

    def test_failed_removal_never_cleans_pointers(self):
        with (
            patch(
                "system_installation.subprocess.run",
                return_value=SimpleNamespace(returncode=1),
            ),
            patch(
                "system_installation.unprovision_for_session"
            ) as cleanup,
        ):
            with self.assertRaises(system.InstallationError):
                self.remove()

            cleanup.assert_not_called()

    def test_wrong_package_rejected(self):
        self.result["package"] = "nord-browser"

        with (
            patch(
                "system_installation.subprocess.run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(self.result),
                ),
            ),
            patch(
                "system_installation.unprovision_for_session"
            ) as cleanup,
        ):
            with self.assertRaises(system.InstallationError):
                self.remove()

            cleanup.assert_not_called()

    def test_cleanup_failure_preserves_removal_result(self):
        with (
            patch(
                "system_installation.subprocess.run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(self.result),
                ),
            ),
            patch(
                "system_installation.unprovision_for_session",
                return_value=False,
            ),
        ):
            result = self.remove()

            self.assertEqual(result["state"], "removed")
            self.assertFalse(result["userUnprovisioned"])


if __name__ == "__main__":
    unittest.main()
