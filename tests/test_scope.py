import unittest

from scope import is_in_scope, normalize_domain, scoped_query


class ScopeTests(unittest.TestCase):
    def test_empty_domain_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "AUTHORIZED_DOMAIN"):
            normalize_domain("")

    def test_wildcard_domain_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_domain("*.example.com")

    def test_domain_is_normalized(self):
        self.assertEqual(normalize_domain(" Example.COM. "), "example.com")

    def test_root_and_subdomains_are_in_scope(self):
        self.assertTrue(is_in_scope("example.com", "example.com"))
        self.assertTrue(is_in_scope("api.example.com.", "example.com"))

    def test_lookalike_suffix_is_out_of_scope(self):
        self.assertFalse(is_in_scope("notexample.com", "example.com"))

    def test_query_contains_hostname_filter(self):
        self.assertEqual(
            scoped_query('"X-Powered-By: PHP/8.4.1"', "example.com"),
            '"X-Powered-By: PHP/8.4.1" hostname:example.com',
        )


if __name__ == "__main__":
    unittest.main()
