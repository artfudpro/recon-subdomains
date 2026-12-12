"""Tests for recon_subdomains. No network needed.
Run: python3 -m unittest -v
"""

import json
import unittest

import recon_subdomains as rs

CRTSH_FIXTURE = [
    {"common_name": "example.com",
     "name_value": "example.com\nwww.example.com"},
    {"common_name": "*.example.com",
     "name_value": "*.example.com\napi.example.com"},
    {"common_name": "dev.example.com",
     "name_value": "dev.example.com\nwww.example.com"},  # duplicate www
    {"common_name": "other.org",
     "name_value": "other.org\nwww.other.org"},  # out of scope
    {"common_name": "mail.example.com",
     "name_value": "mail.example.com\nadmin@EXAMPLE.com\nnot a host"},
    {"name_value": "staging.Example.COM."},  # case + trailing dot
    {},  # empty entry
]


class ParseCrtshTests(unittest.TestCase):
    def test_extracts_unique_sorted_in_scope(self):
        names = rs.parse_crtsh(CRTSH_FIXTURE, "example.com")
        self.assertEqual(names, [
            "api.example.com",
            "dev.example.com",
            "example.com",
            "mail.example.com",
            "staging.example.com",
            "www.example.com",
        ])

    def test_wildcard_collapses_to_base(self):
        names = rs.parse_crtsh(
            [{"name_value": "*.sub.example.com"}], "example.com")
        self.assertEqual(names, ["sub.example.com"])

    def test_lookalike_domain_filtered(self):
        names = rs.parse_crtsh(
            [{"name_value": "example.com.evil.com\nnotexample.com"}],
            "example.com")
        self.assertEqual(names, [])

    def test_empty_payload(self):
        self.assertEqual(rs.parse_crtsh([], "example.com"), [])


class NormalizeTests(unittest.TestCase):
    def test_strips_scheme_path_port(self):
        self.assertEqual(rs.normalize_domain("https://Example.COM:8443/x"),
                         "example.com")
        self.assertEqual(rs.normalize_domain("example.com."), "example.com")


class WordlistTests(unittest.TestCase):
    def test_wordlist_sanity(self):
        self.assertGreaterEqual(len(rs.WORDLIST), 60)
        self.assertEqual(len(rs.WORDLIST), len(set(rs.WORDLIST)))  # unique
        for word in rs.WORDLIST:
            self.assertRegex(word, r"^[a-z0-9-]+$")
        for expected in ("www", "api", "dev", "staging", "admin", "mail", "vpn"):
            self.assertIn(expected, rs.WORDLIST)


class BruteTests(unittest.TestCase):
    def test_only_resolving_reported(self):
        fake_dns = {"www.example.com": "93.184.216.34",
                    "api.example.com": "93.184.216.35"}
        hits = rs.brute_force("example.com", words=["www", "api", "nope"],
                              workers=2, delay=0,
                              resolver=lambda n: fake_dns.get(n))
        self.assertEqual(hits, [("api.example.com", "93.184.216.35"),
                                ("www.example.com", "93.184.216.34")])


class FormatTests(unittest.TestCase):
    def test_plain_format(self):
        rows = [{"name": "www.example.com", "ip": "1.2.3.4"},
                {"name": "api.example.com"}]
        self.assertEqual(rs.format_results(rows, False),
                         "www.example.com\t1.2.3.4\napi.example.com")

    def test_json_format(self):
        rows = [{"name": "www.example.com", "ip": None}]
        self.assertEqual(json.loads(rs.format_results(rows, True)), rows)

    def test_empty_format(self):
        self.assertEqual(rs.format_results([], False), "")


if __name__ == "__main__":
    unittest.main()
