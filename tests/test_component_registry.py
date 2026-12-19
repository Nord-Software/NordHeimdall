import unittest

from heimdall import TRACKED_PACKAGES


class ComponentRegistryTests(unittest.TestCase):
    def test_native_foundation_components_are_recognized(self):
        self.assertTrue({
            "nordos-foundation",
            "nord-heimdall",
            "nord-thor",
        }.issubset(TRACKED_PACKAGES))


if __name__ == "__main__":
    unittest.main()
