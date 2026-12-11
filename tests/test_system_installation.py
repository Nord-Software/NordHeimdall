"""Heimdall administrative installation tests."""

import subprocess
import unittest

from unittest.mock import patch

from system_installation import (
    InstallationError,
    install_application,
)


class SystemInstallationTests(unittest.TestCase):

    def setUp(self):
        patches = (
            patch(
                "system_installation.os.geteuid",
                return_value=0,
            ),
            patch(
                "system_installation.sys.stdin.isatty",
                return_value=True,
            ),
            patch(
                "system_installation.Path.is_file",
                return_value=True,
            ),
            patch("system_installation.subprocess.run"),
        )

        mocks = []

        for item in patches:
            mocks.append(item.start())
            self.addCleanup(item.stop)

        self.uid, self.tty, self.available, self.run = mocks

        self.run.return_value = subprocess.CompletedProcess(
            [], 0
        )

    def test_installation_delegated_to_thor(self):
        self.assertEqual(
            install_application(
                "nord-write.npkg",
                "nord-software",
            ),
            0,
        )

        self.assertEqual(
            self.run.call_args.args[0],
            [
                "/usr/bin/nord-thor-admin",
                "nord-write.npkg",
                "--publisher",
                "nord-software",
            ],
        )

    def test_unprivileged_request_rejected(self):
        self.uid.return_value = 1000

        with self.assertRaises(InstallationError):
            install_application(
                "editor.npkg", "publisher"
            )

        self.run.assert_not_called()

    def test_noninteractive_request_rejected(self):
        self.tty.return_value = False

        with self.assertRaises(InstallationError):
            install_application(
                "editor.npkg", "publisher"
            )

        self.run.assert_not_called()

    def test_invalid_package_rejected(self):
        for package in (
            "../editor.npkg",
            "/tmp/editor.npkg",
            "editor.deb",
            "--help",
        ):
            with self.subTest(package=package):
                with self.assertRaises(InstallationError):
                    install_application(
                        package, "publisher"
                    )

        self.run.assert_not_called()

    def test_invalid_publisher_rejected(self):
        with self.assertRaises(InstallationError):
            install_application(
                "editor.npkg", "../publisher"
            )

        self.run.assert_not_called()

    def test_missing_thor_rejected(self):
        self.available.return_value = False

        with self.assertRaises(InstallationError):
            install_application(
                "editor.npkg", "publisher"
            )

        self.run.assert_not_called()

    def test_failure_propagated(self):
        self.run.return_value = subprocess.CompletedProcess(
            [], 1
        )

        self.assertEqual(
            install_application(
                "editor.npkg", "publisher"
            ),
            1,
        )


if __name__ == "__main__":
    unittest.main()
