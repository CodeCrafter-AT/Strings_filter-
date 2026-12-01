"""Tests for indicator detection, IPv4/IPv6 validation, regex filtering, dedupe, and sorting."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from strings_filter.config import FilterConfig
from strings_filter.errors import InvalidRegexError
from strings_filter.filtering import FilterCriteria, scan_and_filter_file
from strings_filter.indicators import (
    detect_config_keys,
    detect_domains,
    detect_emails,
    detect_extensions,
    detect_ips,
    detect_paths,
    detect_registry_paths,
    detect_urls,
)


class TestIndicatorsAndFiltering(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_url_and_validated_ip_detectors(self) -> None:
        urls = detect_urls("Connect to https://api.example.com:8443/v1/auth?x=1 and http://192.0.2.10/a")
        self.assertEqual([u.value for u in urls], ["https://api.example.com:8443/v1/auth?x=1", "http://192.0.2.10/a"])

        # Valid IPv4 + IPv6 vs invalid octets (999.999.999.999, 256.1.1.1)
        ips = detect_ips("valid 192.168.1.10 and [2001:db8::1] invalid 999.999.999.999 256.1.1.1")
        self.assertEqual([(i.value, i.sub_type) for i in ips], [("192.168.1.10", "ipv4"), ("2001:db8::1", "ipv6")])

        no_v6 = detect_ips("2001:db8::1 and 10.0.0.5", include_ipv6=False)
        self.assertEqual([i.value for i in no_v6], ["10.0.0.5"])

    def test_paths_emails_domains_registry_extensions_and_config_keys(self) -> None:
        # Paths (ensuring URL paths are NOT falsely flagged as Linux file paths)
        self.assertEqual(detect_paths("https://example.org/etc/passwd"), [])

        lin = detect_paths("read /etc/shadow and /var/log/auth.log")
        self.assertEqual({p.value for p in lin}, {"/etc/shadow", "/var/log/auth.log"})

        win = detect_paths(r"C:\Windows\System32\cmd.exe and %APPDATA%\Updater\run.ps1")
        self.assertTrue(any(p.sub_type == "windows" for p in win))

        unc = detect_paths(r"\\fileserver01\share\payload.dll")
        self.assertEqual([(p.sub_type, p.value) for p in unc], [("unc", r"\\fileserver01\share\payload.dll")])

        rel = detect_paths("./config/prod.json ../bin/helper")
        self.assertEqual({p.sub_type for p in rel}, {"relative"})

        self.assertEqual([e.value for e in detect_emails("contact sec@example.org")], ["sec@example.org"])
        self.assertEqual([d.value for d in detect_domains("beacon.example.net payload.exe")], ["beacon.example.net"])
        self.assertEqual(
            [r.value for r in detect_registry_paths(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run")],
            [r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"],
        )
        self.assertEqual([x.value for x in detect_extensions("load payload.exe and config.json")], ["payload.exe", "config.json"])
        self.assertTrue(len(detect_config_keys("API_KEY=abc12345")) >= 1)

    def test_filtering_dedupe_sorting_and_invalid_regex(self) -> None:
        sample = self.tmp_dir / "strings.bin"
        sample.write_bytes(
            b"\x00".join(
                [
                    b"https://z-host.example.com/a",
                    b"https://a-host.example.com/b",
                    b"https://A-HOST.example.com/b",
                    b"192.168.10.20",
                    b"999.888.777.666",
                    b"/usr/local/bin/worker",
                    b"debug_ignore_this_url_https://ignore.example.com",
                ]
            )
        )

        # Invalid regex must raise InvalidRegexError
        bad_crit = FilterCriteria(include_patterns=["[unclosed"])
        with self.assertRaises(InvalidRegexError):
            scan_and_filter_file(sample, FilterConfig(), bad_crit)

        # URL filter + exclude + ignore_case + dedupe + alpha sort
        crit = FilterCriteria(
            indicator_types={"urls"},
            exclude_patterns=["ignore"],
            ignore_case=True,
            deduplicate=True,
            sort_by="alpha",
        )
        res = scan_and_filter_file(sample, FilterConfig(encoding="ascii"), crit)
        self.assertEqual(
            [m.value for m in res.matches],
            ["https://a-host.example.com/b", "https://z-host.example.com/a"],
        )
        self.assertEqual(res.matches[0].occurrence_count, 2)
        self.assertEqual(res.stats.duplicates_removed, 1)


if __name__ == "__main__":
    unittest.main()
