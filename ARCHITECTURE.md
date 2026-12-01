# Architecture

`strings-filter` is organized into clean, single-purpose modules under `src/strings_filter/`:

```text
src/strings_filter/
├── __init__.py       # Package version
├── __main__.py       # `python -m strings_filter` entry point
├── errors.py         # Explicit exception hierarchy & ExitCode enum
├── config.py         # FilterConfig dataclass & TOML/JSON loader
├── logging_setup.py  # Stderr logger configuration
├── models.py         # ExtractedString, IndicatorMatch, FilteredRecord, ExtractionStats, FileScanResult
├── file_reader.py    # Path validation, symlink checks, streaming chunk iterator, directory traversal
├── encodings.py      # Stateful streaming AsciiStreamExtractor & Utf16LeStreamExtractor (even/odd parity)
├── indicators.py     # Independent pattern detectors (URLs, validated IPs, paths, emails, domains, registry, etc.)
├── filtering.py      # Single-pass FilterCriteria compilation, filtering, deduplication, and sorting
├── serializers.py    # Terminal, JSON, CSV, and plain text output formatters
└── cli.py            # CLI parser, progress reporter, batch handling, exit codes
```

## Streaming Design

1. `file_reader.iter_file_chunks` reads sequential `chunk_size` slices with `offset` tracking.
2. `AsciiStreamExtractor` and `Utf16LeStreamExtractor` maintain bounded per-run carry-over buffers so strings split across arbitrary chunk boundaries (including odd chunk sizes) are reassembled cleanly with exact start byte offsets.
3. `filtering.scan_and_filter_file` processes each extracted string in one pass through regex include/exclude checks, indicator detectors, and optional deduplication (`--unique`), enforcing `max_results`.
