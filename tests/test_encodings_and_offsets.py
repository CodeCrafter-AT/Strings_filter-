"""Tests for ASCII/UTF-16LE streaming extraction, exact offsets, chunk boundaries, and large/empty/random files."""

from __future__ import annotations

import random
import tempfile
import unittest
from pathlib import Path

from strings_filter.config import FilterConfig
from strings_filter.encodings import stream_extract_strings


class TestEncodingsAndOffsets(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_exact_offsets_ascii_and_utf16le_even_and_odd_alignment(self) -> None:
        blob = bytearray(b"\x00\x01\x02\x03")  # offsets 0..3
        ascii_off = len(blob)  # 4
        blob.extend(b"https://c2.example.org/beacon")
        blob.extend(b"\x00\xff\xfe")  # 3 bytes -> puts next string at odd offset!
        utf16_odd_off = len(blob)  # 36 (even) or let's force odd:
        if utf16_odd_off % 2 == 0:
            blob.append(0xFF)
            utf16_odd_off = len(blob)
        blob.extend("C:\\Windows\\Temp\\drop.exe".encode("utf-16-le"))
        blob.extend(b"\x00\x00\xab")
        utf16_even_off = len(blob)
        if utf16_even_off % 2 == 1:
            blob.append(0xAB)
            utf16_even_off = len(blob)
        blob.extend("API_KEY=secret12345".encode("utf-16-le"))

        sample = self.tmp_dir / "mixed.bin"
        sample.write_bytes(bytes(blob))

        cfg = FilterConfig(min_length=4, encoding="both")
        extracted = list(stream_extract_strings(sample, cfg))

        by_val = {(e.value, e.encoding): e.offset for e in extracted}
        self.assertEqual(by_val[("https://c2.example.org/beacon", "ascii")], ascii_off)
        self.assertEqual(by_val[("C:\\Windows\\Temp\\drop.exe", "utf16le")], utf16_odd_off)
        self.assertEqual(by_val[("API_KEY=secret12345", "utf16le")], utf16_even_off)

    def test_chunk_boundary_continuity_even_and_odd_chunk_sizes(self) -> None:
        # Place ASCII right across byte 64 and UTF-16LE right across byte 130 (and odd chunk 65)
        blob = bytearray(b"\x00" * 58)
        ascii_off = 58
        blob.extend(b"BOUNDARY_ASCII_STRING_12345")  # spans 58..85 (crosses 64 and 65!)
        blob.extend(b"\xff" * 40)
        utf16_off = len(blob)  # 125 (odd!)
        blob.extend("UTF16_BOUNDARY_PATH".encode("utf-16-le"))  # 38 bytes: 125..163 (crosses 128, 130!)
        blob.extend(b"\x00\x00")

        sample = self.tmp_dir / "boundary.bin"
        sample.write_bytes(bytes(blob))

        for chunk_size in (64, 65, 128):
            cfg = FilterConfig(min_length=6, encoding="both", chunk_size=chunk_size)
            items = list(stream_extract_strings(sample, cfg))
            by_val = {(e.value, e.encoding): e.offset for e in items}
            self.assertEqual(by_val[("BOUNDARY_ASCII_STRING_12345", "ascii")], ascii_off)
            self.assertEqual(by_val[("UTF16_BOUNDARY_PATH", "utf16le")], utf16_off)

    def test_max_length_truncation_without_memory_blowup(self) -> None:
        sample = self.tmp_dir / "long_run.bin"
        sample.write_bytes(b"\x00" * 10 + (b"A" * 500) + b"\x00\xff" + ("B" * 200).encode("utf-16-le"))
        cfg = FilterConfig(min_length=4, max_length=32, chunk_size=64)
        items = list(stream_extract_strings(sample, cfg))
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].value, "A" * 32)
        self.assertEqual(items[0].offset, 10)
        self.assertTrue(items[0].truncated)
        self.assertEqual(items[1].value, "B" * 32)
        self.assertEqual(items[1].offset, 512)
        self.assertTrue(items[1].truncated)

    def test_large_file_streaming_empty_and_random_binary(self) -> None:
        # Empty file
        empty = self.tmp_dir / "empty.bin"
        empty.write_bytes(b"")
        self.assertEqual(list(stream_extract_strings(empty, FilterConfig())), [])

        # Deterministic random binary content (128 KiB)
        rng = random.Random(1337)
        rand_path = self.tmp_dir / "random.bin"
        rand_path.write_bytes(bytes(rng.getrandbits(8) for _ in range(128 * 1024)))
        rand_items = list(stream_extract_strings(rand_path, FilterConfig(min_length=6)))
        self.assertIsInstance(rand_items, list)

        # Large file (~11 MiB) with embedded indicator near the end
        large_path = self.tmp_dir / "large_11mb.bin"
        target_offset = 10 * 1024 * 1024 + 123
        with large_path.open("wb") as fh:
            fh.write(b"\x00" * target_offset)
            fh.write(b"https://late-offset.example.com/check")
            fh.write(b"\x00" * 4096)

        cfg = FilterConfig(min_length=8, encoding="ascii", chunk_size=1024 * 1024)
        progress_calls: list[tuple[int, int]] = []
        items = list(
            stream_extract_strings(
                large_path, cfg, progress_callback=lambda d, t: progress_calls.append((d, t))
            )
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].offset, target_offset)
        self.assertEqual(items[0].value, "https://late-offset.example.com/check")
        self.assertGreaterEqual(len(progress_calls), 10)


if __name__ == "__main__":
    unittest.main()
