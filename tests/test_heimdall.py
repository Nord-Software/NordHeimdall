import unittest

from heimdall import update_plan


class UpdatePlanTests(unittest.TestCase):

    def setUp(self):
        self.inventory = {
            "architecture": "x86_64",
            "packages": {
                "nord-write": "1.0",
            },
        }

        self.candidate = {
            "formatVersion": 1,
            "product": "NordOS",
            "architecture": "x86_64",
            "release": "test-release",
            "packages": {
                "nord-write": "2.0",
            },
        }

    def test_version_change(self):
        plan = update_plan(self.inventory, self.candidate)
        self.assertEqual(
            plan["changes"][0]["action"],
            "version-change",
        )

    def test_unchanged(self):
        self.candidate["packages"]["nord-write"] = "1.0"
        plan = update_plan(self.inventory, self.candidate)
        self.assertEqual(
            plan["changes"][0]["action"],
            "unchanged",
        )

    def test_missing_package(self):
        self.inventory["packages"] = {}
        plan = update_plan(self.inventory, self.candidate)
        self.assertEqual(
            plan["changes"][0]["action"],
            "install",
        )

    def test_wrong_product(self):
        self.candidate["product"] = "OtherOS"
        with self.assertRaises(ValueError):
            update_plan(self.inventory, self.candidate)

    def test_wrong_architecture(self):
        self.candidate["architecture"] = "aarch64"
        with self.assertRaises(ValueError):
            update_plan(self.inventory, self.candidate)

    def test_unknown_package(self):
        self.candidate["packages"]["unknown"] = "1.0"
        with self.assertRaises(ValueError):
            update_plan(self.inventory, self.candidate)

    def test_unsupported_format(self):
        self.candidate["formatVersion"] = 999
        with self.assertRaises(ValueError):
            update_plan(self.inventory, self.candidate)

    def test_plan_does_not_authorize_execution(self):
        plan = update_plan(self.inventory, self.candidate)
        self.assertFalse(plan["executionAuthorized"])
        self.assertFalse(plan["authenticated"])


if __name__ == "__main__":
    unittest.main()
