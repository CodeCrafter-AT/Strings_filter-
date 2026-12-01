"""Streaming ASCII and UTF-16LE string extractors with exact byte offsets and chunk-boundary continuity."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Iterator

from strings_filter.config import FilterConfig
from strings_filter.file_reader import iter_file_chunks, validate_file_path
from strings_filter.models import ExtractedString

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]+")
_ZERO_RUN_RE = re.compile(rb"\x00+")


class AsciiStreamExtractor:
    """Stateful streaming extractor for printable ASCII byte sequences (0x20..0x7E)."""

    def __init__(self, min_length: int, max_length: int) -> None:
        self.min_length = min_length
        self.max_length = max_length
        self._pending = bytearray()
        self._pending_offset: int | None = None
        self._pending_truncated = False

    def feed(self, chunk: bytes, chunk_offset: int) -> Iterator[ExtractedString]:
        """Process one chunk and yield completed ASCII strings."""
        if not chunk:
            return

        chunk_len = len(chunk)
        matches = list(_ASCII_RUN_RE.finditer(chunk))

        if not matches:
            if self._pending_offset is not None:
                yield from self._flush()
            return

        first = matches[0]
        idx_start = 0

        if self._pending_offset is not None:
            if first.start() == 0:
                self._append_pending(first.group(0))
                if first.end() == chunk_len:
                    # Entire chunk continued the pending run
                    return
                yield from self._flush()
                idx_start = 1
            else:
                yield from self._flush()

        last_idx = len(matches) - 1
        for i in range(idx_start, len(matches)):
            m = matches[i]
            start, end = m.start(), m.end()
            if i == last_idx and end == chunk_len:
                # Touches chunk boundary; defer to next chunk
                self._pending_offset = chunk_offset + start
                self._pending.clear()
                self._pending_truncated = False
                self._append_pending(m.group(0))
                break

            run_len = end - start
            if run_len >= self.min_length:
                truncated = run_len > self.max_length
                text = m.group(0)[: self.max_length].decode("ascii")
                yield ExtractedString(
                    value=text,
                    encoding="ascii",
                    offset=chunk_offset + start,
                    length=len(text),
                    truncated=truncated,
                )

    def finalize(self) -> Iterator[ExtractedString]:
        """Flush any trailing string at EOF."""
        yield from self._flush()

    def _append_pending(self, data: bytes) -> None:
        remaining_cap = self.max_length - len(self._pending)
        if remaining_cap > 0:
            self._pending.extend(data[:remaining_cap])
        if len(data) > remaining_cap:
            self._pending_truncated = True

    def _flush(self) -> Iterator[ExtractedString]:
        if self._pending_offset is not None and len(self._pending) >= self.min_length:
            yield ExtractedString(
                value=self._pending.decode("ascii"),
                encoding="ascii",
                offset=self._pending_offset,
                length=len(self._pending),
                truncated=self._pending_truncated,
            )
        self._pending.clear()
        self._pending_offset = None
        self._pending_truncated = False


class _Utf16LeParityLane:
    """Single-parity (even or odd byte alignment) streaming UTF-16LE extractor."""

    def __init__(self, parity: int, min_length: int, max_length: int) -> None:
        self.parity = parity
        self.min_length = min_length
        self.max_length = max_length
        self._leftover: int | None = None
        self._pending = bytearray()
        self._pending_offset: int | None = None
        self._pending_truncated = False

    def feed(self, chunk: bytes, chunk_offset: int) -> Iterator[ExtractedString]:
        if not chunk:
            return

        pos = 0
        if self._leftover is not None:
            b0 = self._leftover
            b1 = chunk[0]
            self._leftover = None
            pair_offset = chunk_offset - 1
            if 0x20 <= b0 <= 0x7E and b1 == 0x00:
                if self._pending_offset is None:
                    self._pending_offset = pair_offset
                self._append_char(b0)
            else:
                yield from self._flush()
            pos = 1

        if pos >= len(chunk):
            return

        if (chunk_offset + pos) % 2 != self.parity:
            pos += 1
        if pos >= len(chunk):
            return

        avail = len(chunk) - pos
        even_len = avail - (avail % 2)
        if avail % 2 == 1:
            self._leftover = chunk[-1]

        if even_len == 0:
            return

        b0_bytes = chunk[pos : pos + even_len : 2]
        b1_bytes = chunk[pos + 1 : pos + even_len : 2]
        total_chars = len(b0_bytes)
        base_offset = chunk_offset + pos

        zero_runs = list(_ZERO_RUN_RE.finditer(b1_bytes))
        if not zero_runs:
            if self._pending_offset is not None:
                yield from self._flush()
            return

        for z_match in zero_runs:
            z_start, z_end = z_match.start(), z_match.end()
            touches_start = z_start == 0
            touches_end = z_end == total_chars

            if not touches_start and self._pending_offset is not None:
                yield from self._flush()

            # Skip internal short zero runs quickly unless continuing or reaching chunk end
            if not touches_start and not touches_end and (z_end - z_start) < self.min_length:
                continue

            sub_b0 = b0_bytes[z_start:z_end]
            ascii_runs = list(_ASCII_RUN_RE.finditer(sub_b0))
            if not ascii_runs:
                if touches_start and self._pending_offset is not None:
                    yield from self._flush()
                continue

            for idx, a_match in enumerate(ascii_runs):
                k_start = z_start + a_match.start()
                k_end = z_start + a_match.end()
                is_first = touches_start and idx == 0 and a_match.start() == 0
                is_last = touches_end and idx == (len(ascii_runs) - 1) and k_end == total_chars

                if is_first and self._pending_offset is not None:
                    self._append_bytes(a_match.group(0))
                    if is_last:
                        continue
                    yield from self._flush()
                    continue

                if self._pending_offset is not None:
                    yield from self._flush()

                abs_off = base_offset + k_start * 2
                if is_last:
                    self._pending_offset = abs_off
                    self._pending.clear()
                    self._pending_truncated = False
                    self._append_bytes(a_match.group(0))
                else:
                    run_len = k_end - k_start
                    if run_len >= self.min_length:
                        truncated = run_len > self.max_length
                        text = a_match.group(0)[: self.max_length].decode("ascii")
                        yield ExtractedString(
                            value=text,
                            encoding="utf16le",
                            offset=abs_off,
                            length=len(text),
                            truncated=truncated,
                        )

    def finalize(self) -> Iterator[ExtractedString]:
        yield from self._flush()

    def _append_char(self, byte_val: int) -> None:
        if len(self._pending) < self.max_length:
            self._pending.append(byte_val)
        else:
            self._pending_truncated = True

    def _append_bytes(self, data: bytes) -> None:
        remaining = self.max_length - len(self._pending)
        if remaining > 0:
            self._pending.extend(data[:remaining])
        if len(data) > remaining:
            self._pending_truncated = True

    def _flush(self) -> Iterator[ExtractedString]:
        if self._pending_offset is not None and len(self._pending) >= self.min_length:
            yield ExtractedString(
                value=self._pending.decode("ascii"),
                encoding="utf16le",
                offset=self._pending_offset,
                length=len(self._pending),
                truncated=self._pending_truncated,
            )
        self._pending.clear()
        self._pending_offset = None
        self._pending_truncated = False


class Utf16LeStreamExtractor:
    """Streaming UTF-16LE extractor checking both even and odd byte alignments."""

    def __init__(self, min_length: int, max_length: int) -> None:
        self._even = _Utf16LeParityLane(0, min_length, max_length)
        self._odd = _Utf16LeParityLane(1, min_length, max_length)

    def feed(self, chunk: bytes, chunk_offset: int) -> Iterator[ExtractedString]:
        yield from self._even.feed(chunk, chunk_offset)
        yield from self._odd.feed(chunk, chunk_offset)

    def finalize(self) -> Iterator[ExtractedString]:
        yield from self._even.finalize()
        yield from self._odd.finalize()


def stream_extract_strings(
    path: Path,
    config: FilterConfig,
    progress_callback: Callable[[int, int], None] | None = None,
) -> Iterator[ExtractedString]:
    """Stream a binary file once and yield ExtractedString items for configured encodings."""
    validated = validate_file_path(path, config)
    extractors: list[AsciiStreamExtractor | Utf16LeStreamExtractor] = []

    if config.encoding in ("ascii", "both"):
        extractors.append(AsciiStreamExtractor(config.min_length, config.max_length))
    if config.encoding in ("utf16le", "both"):
        extractors.append(Utf16LeStreamExtractor(config.min_length, config.max_length))

    for offset, chunk in iter_file_chunks(validated, config.chunk_size, progress_callback):
        for ext in extractors:
            yield from ext.feed(chunk, offset)

    for ext in extractors:
        yield from ext.finalize()
