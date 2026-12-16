import json
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import heimdall
import system_installation


class UnprovisionTests(unittest.TestCase):

    def result(self):
        return {
            "application": "nord-write",
            "status": "unprovisioned",
            "removed": 1,
        }

    def test_valid_deprovisioning_result(self):
        with patch(
            "heimdall.user_api_request",
            return_value=self.result(),
        ) as request:
            result = heimdall.unprovision_application(
                "nord-write"
            )

            request.assert_called_once_with(
                "applications.unprovision",
                "nord-write",
            )

            self.assertEqual(result, self.result())

    def test_wrong_identity_rejected(self):
        result = self.result()
        result["application"] = "nord-browser"

        with patch(
            "heimdall.user_api_request",
            return_value=result,
        ):
            with self.assertRaises(ValueError):
                heimdall.unprovision_application(
                    "nord-write"
                )

    def test_invalid_removal_count_rejected(self):
        for count in (-1, True, "1", None):
            with self.subTest(count=count):
                result = self.result()
                result["removed"] = count

                with patch(
                    "heimdall.user_api_request",
                    return_value=result,
                ):
                    with self.assertRaises(ValueError):
                        heimdall.unprovision_application(
                            "nord-write"
                        )

    def test_forward_unprovision_request(self):
        executable = Path("/usr/bin/nord-user-api")

        response = {
            "version": 1,
            "ok": True,
            "result": self.result(),
        }

        with (
            patch("heimdall.assert_user_session"),
            patch("heimdall.Path.is_file", return_value=True),
            patch("heimdall.os.access", return_value=True),
            patch(
                "heimdall.subprocess.run",
                return_value=SimpleNamespace(
                    stdout=json.dumps(response),
                    returncode=0,
                ),
            ) as run,
        ):
            result = heimdall.user_api_request(
                "applications.unprovision",
                "nord-write",
            )

            self.assertEqual(result, self.result())

            self.assertEqual(
                run.call_args.args[0],
                [str(executable), "request"],
            )

            self.assertEqual(
                json.loads(run.call_args.kwargs["input"]),
                {
                    "version": 1,
                    "operation": "applications.unprovision",
                    "application": "nord-write",
                },
            )

    def test_invalid_application_rejected(self):
        with patch("heimdall.assert_user_session"):
            with self.assertRaises(ValueError):
                heimdall.user_api_request(
                    "applications.unprovision",
                    "../../Documents",
                )

    def test_session_cleanup_runs_unprivileged(self):
        account = SimpleNamespace(
            pw_uid=1000,
            pw_gid=1000,
            pw_name="nordtest",
            pw_dir="/UserSpace/Home/nordtest",
        )

        with (
            patch(
                "system_installation.os.geteuid",
                return_value=0,
            ),
            patch(
                "system_installation.pwd.getpwuid",
                return_value=account,
            ),
            patch(
                "system_installation.subprocess.run",
                return_value=SimpleNamespace(returncode=0),
            ) as run,
        ):
            self.assertTrue(
                system_installation.unprovision_for_session(
                    account,
                    "nord-write",
                )
            )

            self.assertEqual(
                run.call_args.args[0],
                [
                    "/usr/bin/heimdall",
                    "unprovision-application",
                    "nord-write",
                ],
            )

            self.assertEqual(
                run.call_args.kwargs["user"], 1000
            )

            self.assertEqual(
                run.call_args.kwargs["group"], 1000
            )

            self.assertEqual(
                run.call_args.kwargs["extra_groups"], []
            )


if __name__ == "__main__":
    unittest.main()
