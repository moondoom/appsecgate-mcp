import unittest

from pack.versions import VersionError, in_range, parse_version


class TestVersions(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_version("1.2.3"), (1, 2, 3))
        self.assertEqual(parse_version("0.1.0-rc.1"), (0, 1, 0))

    def test_parse_invalid(self):
        with self.assertRaises(VersionError):
            parse_version("1.2")
        with self.assertRaises(VersionError):
            parse_version("latest")

    def test_in_range(self):
        self.assertTrue(in_range("0.1.0", ">=0.1.0,<0.3.0"))
        self.assertTrue(in_range("0.2.9", ">=0.1.0,<0.3.0"))
        self.assertFalse(in_range("0.3.0", ">=0.1.0,<0.3.0"))
        self.assertFalse(in_range("0.0.9", ">=0.1.0,<0.3.0"))

    def test_invalid_clause(self):
        with self.assertRaises(VersionError):
            in_range("1.0.0", "abc")


if __name__ == "__main__":
    unittest.main()
