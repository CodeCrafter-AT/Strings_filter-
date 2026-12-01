"""Integration tests for strings-filter CLI, serializers, recursive scans, and safety bounds."""

from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from strings_filter import __version__
from strings_filter.cli import main
from strings_filter.errors import ExitCode


class TestCliAndSerializers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

        self.sample = self.tmp_dir / "suspicious.bin"
        payload = bytearray()
        payload.extend(b"\x00\x00")
        payload.extend(b"https://evil.example.org/stage2\x00")
        payload.extend(b"10.20.30.40\x00")
        payload.extend(b"/etc/passwd\x00")
        payload.extend("C:\\Temp\\agent.exe".encode("utf-16-le"))
        payload.extend(b"\x00\x00")
        self.sample.write_bytes(bytes(payload))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_filters_types_encodings_and_offsets(self) -> None:
        code, out, _ = self._run([str(self.sample), "--type", "urls", "--show-offsets", "--quiet"])
        self.assertEqual(code, ExitCode.SUCCESS)
        self.assertIn("0x00000002", out)
        self.assertIn("https://evil.example.org/stage2", out)
        self.assertNotIn("10.20.30.40", out)

        code_ip, out_ip, _ = self._run([str(self.sample), "--type", "ips", "--quiet"])
        self.assertEqual(code_ip, ExitCode.SUCCESS)
        self.assertIn("10.20.30.40", out_ip)
        self.assertNotIn("evil.example.org", out_ip)

        code_u16, out_u16, _ = self._run(
            [str(self.sample), "--encoding", "utf16le", "--min-length", "8", "--quiet"]
        )
        self.assertEqual(code_u16, ExitCode.SUCCESS)
        self.assertIn("C:\\Temp\\agent.exe", out_u16)
        self.assertNotIn("/etc/passwd", out_u16)

    def test_cli_json_csv_and_text_formats(self) -> None:
        # JSON
        code, j_out, _ = self._run([str(self.sample), "--format", "json", "--quiet"])
        self.assertEqual(code, ExitCode.SUCCESS)
        data = json.loads(j_out)
        self.assertEqual(data["file_name"], "suspicious.bin")
        self.assertEqual(data["stats"]["returned_count"], 4)
        self.assertEqual(data["matches"][0]["offset"], 2)

        # CSV
        code_c, c_out, _ = self._run([str(self.sample), "--format", "csv", "--quiet"])
        self.assertEqual(code_c, ExitCode.SUCCESS)
        rows = list(csv.reader(io.StringIO(c_out)))
        self.assertEqual(rows[0][0], "file_name")
        self.assertEqual(len(rows), 5)

        # Plain text with offsets
        code_t, t_out, _ = self._run(
            [str(self.sample), "--format", "text", "--show-offsets", "--type", "paths", "--quiet"]
        )
        self.assertEqual(code_t, ExitCode.SUCCESS)
        self.assertIn("/etc/passwd", t_out)
        self.assertIn("C:\\Temp\\agent.exe", t_out)

    def test_recursive_scan_symlink_and_invalid_regex_exit_codes(self) -> None:
        sub = self.tmp_dir / "samples" / "nested"
        sub.mkdir(parents=True)
        (sub / "a.bin").write_bytes(b"https://one.example.com\x00")
        (self.tmp_dir / "samples" / "b.bin").write_bytes(b"http://two.example.com\x00")

        code, out, _ = self._run(
            [str(self.tmp_dir / "samples"), "--recursive", "--type", "urls", "--format", "json", "--quiet"]
        )
        self.assertEqual(code, ExitCode.SUCCESS)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["files_succeeded"], 2)
        self.assertEqual(payload["summary"]["total_matches"], 2)

        # Symlink refused by default
        link = self.tmp_dir / "link.bin"
        link.symlink_to(self.sample)
        code_sym, _, _ = self._run([str(link), "--quiet"])
        self.assertEqual(code_sym, ExitCode.USAGE_OR_INPUT_ERROR)

        # Invalid regex returns usage error
        code_rx, _, err_rx = self._run([str(self.sample), "--include", "(unclosed", "--quiet"])
        self.assertEqual(code_rx, ExitCode.USAGE_OR_INPUT_ERROR)
        self.assertIn("Invalid --include regex", err_rx)

    def test_subprocess_version(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [sys.executable, "-m", "strings_filter", "--version"],
            cwd=str(repo_root),
            env={"PYTHONPATH": str(repo_root / "src")},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main()
