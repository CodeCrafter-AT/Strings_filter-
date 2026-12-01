"""Data models for extracted strings, detected indicators, and scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ExtractedString:
    """Raw extracted string with encoding and exact byte offset."""

    value: str
    encoding: str  # "ascii" | "utf16le"
    offset: int
    length: int
    truncated: bool = False


@dataclass(frozen=True)
class IndicatorMatch:
    """Single indicator hit detected within an extracted string."""

    category: str  # "urls" | "ips" | "paths" | "emails" | "domains" | "registry" | "extensions" | "config_keys"
    value: str
    sub_type: str | None = None


@dataclass
class FilteredRecord:
    """Filtered extracted string paired with detected indicators and deduplication count."""

    value: str
    encoding: str
    offset: int
    length: int
    categories: list[str] = field(default_factory=list)
    indicators: list[IndicatorMatch] = field(default_factory=list)
    occurrence_count: int = 1
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "encoding": self.encoding,
            "offset": self.offset,
            "hex_offset": f"0x{self.offset:08x}",
            "length": self.length,
            "categories": self.categories,
            "indicators": [asdict(i) for i in self.indicators],
            "occurrence_count": self.occurrence_count,
            "truncated": self.truncated,
        }


@dataclass
class ExtractionStats:
    """Summary counters collected during streaming scan."""

    total_extracted_raw: int = 0
    ascii_extracted: int = 0
    utf16le_extracted: int = 0
    matched_before_dedupe: int = 0
    returned_count: int = 0
    duplicates_removed: int = 0
    category_counts: dict[str, int] = field(default_factory=dict)


@dataclass
class FileScanResult:
    """Complete scan result for a single binary file."""

    file_name: str
    file_path: str
    file_size: int
    encodings_scanned: list[str]
    stats: ExtractionStats
    matches: list[FilteredRecord]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "file_path": self.file_path,
            "file_size": self.file_size,
            "encodings_scanned": self.encodings_scanned,
            "stats": asdict(self.stats),
            "matches": [m.to_dict() for m in self.matches],
        }
