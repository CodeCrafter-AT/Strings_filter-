"""Single-pass streaming filtering, deduplication, and sorting engine."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from strings_filter.config import FilterConfig
from strings_filter.encodings import stream_extract_strings
from strings_filter.errors import ConfigError, InvalidRegexError, ResourceLimitError
from strings_filter.indicators import ALL_INDICATOR_TYPES, detect_indicators
from strings_filter.models import ExtractionStats, FileScanResult, FilteredRecord

VALID_SORT_MODES = ("offset", "alpha")


@dataclass
class FilterCriteria:
    """User-specified indicator types, regex filters, deduplication, and sorting."""

    indicator_types: set[str] = field(default_factory=set)
    include_patterns: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)
    ignore_case: bool = False
    deduplicate: bool = False
    sort_by: str = "offset"

    def validate_and_compile(self) -> tuple[list[re.Pattern[str]], list[re.Pattern[str]]]:
        """Validate filter options and compile include/exclude regular expressions."""
        for t in self.indicator_types:
            if t not in ALL_INDICATOR_TYPES:
                raise ConfigError(
                    f"Unsupported indicator type {t!r}; expected one of {ALL_INDICATOR_TYPES}"
                )
        if self.sort_by not in VALID_SORT_MODES:
            raise ConfigError(
                f"Unsupported sort mode {self.sort_by!r}; expected one of {VALID_SORT_MODES}"
            )

        flags = re.IGNORECASE if self.ignore_case else 0
        compiled_inc: list[re.Pattern[str]] = []
        compiled_exc: list[re.Pattern[str]] = []

        for raw in self.include_patterns:
            try:
                compiled_inc.append(re.compile(raw, flags))
            except re.error as exc:
                raise InvalidRegexError(f"Invalid --include regex {raw!r}: {exc}") from exc

        for raw in self.exclude_patterns:
            try:
                compiled_exc.append(re.compile(raw, flags))
            except re.error as exc:
                raise InvalidRegexError(f"Invalid --exclude regex {raw!r}: {exc}") from exc

        return compiled_inc, compiled_exc


def scan_and_filter_file(
    path: Path,
    config: FilterConfig,
    criteria: FilterCriteria,
    progress_callback: Callable[[int, int], None] | None = None,
) -> FileScanResult:
    """Stream a file once, extract strings, classify indicators, and apply filters."""
    include_res, exclude_res = criteria.validate_and_compile()
    file_size = path.stat().st_size

    stats = ExtractionStats()
    category_counter: Counter[str] = Counter()
    records: list[FilteredRecord] = []
    dedupe_map: dict[tuple[str, str], FilteredRecord] = {}

    require_indicator_filter = bool(criteria.indicator_types)
    detector_scope = criteria.indicator_types if require_indicator_filter else None

    for item in stream_extract_strings(path, config, progress_callback=progress_callback):
        stats.total_extracted_raw += 1
        if item.encoding == "ascii":
            stats.ascii_extracted += 1
        else:
            stats.utf16le_extracted += 1

        text = item.value

        if include_res and not all(rx.search(text) for rx in include_res):
            continue
        if exclude_res and any(rx.search(text) for rx in exclude_res):
            continue

        indicators = detect_indicators(
            text, enabled_types=detector_scope, include_ipv6=config.include_ipv6
        )
        categories = sorted({ind.category for ind in indicators})

        if require_indicator_filter and not (set(categories) & criteria.indicator_types):
            continue

        stats.matched_before_dedupe += 1
        for cat in categories:
            category_counter[cat] += 1

        if criteria.deduplicate:
            norm_val = text.lower() if criteria.ignore_case else text
            key = (item.encoding, norm_val)
            existing = dedupe_map.get(key)
            if existing is not None:
                existing.occurrence_count += 1
                stats.duplicates_removed += 1
                continue

            rec = FilteredRecord(
                value=text,
                encoding=item.encoding,
                offset=item.offset,
                length=item.length,
                categories=categories,
                indicators=indicators,
                occurrence_count=1,
                truncated=item.truncated,
            )
            dedupe_map[key] = rec
            records.append(rec)
        else:
            records.append(
                FilteredRecord(
                    value=text,
                    encoding=item.encoding,
                    offset=item.offset,
                    length=item.length,
                    categories=categories,
                    indicators=indicators,
                    occurrence_count=1,
                    truncated=item.truncated,
                )
            )

        if len(records) > config.max_results:
            raise ResourceLimitError(
                f"Matched results exceeded max_results limit ({config.max_results}) in {path}; "
                "refine filters or increase --min-length / max_results."
            )

    if criteria.sort_by == "alpha":
        if criteria.ignore_case:
            records.sort(key=lambda r: (r.value.lower(), r.offset))
        else:
            records.sort(key=lambda r: (r.value, r.offset))
    else:
        records.sort(key=lambda r: (r.offset, r.encoding))

    stats.returned_count = len(records)
    stats.category_counts = dict(sorted(category_counter.items()))

    encodings_scanned = (
        ["ascii", "utf16le"] if config.encoding == "both" else [config.encoding]
    )
    return FileScanResult(
        file_name=path.name,
        file_path=str(path),
        file_size=file_size,
        encodings_scanned=encodings_scanned,
        stats=stats,
        matches=records,
    )
