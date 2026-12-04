# strings-filter

An offline, streaming Python 3 command-line utility for extracting **ASCII** and **UTF-16LE** strings from arbitrary binary files and filtering forensic indicators (URLs, validated IPv4/IPv6 addresses, file paths, emails, domains, Windows registry paths, file extensions, and configuration keys).

## Features

- **Streaming Extraction**: Reads files in configurable chunks (default 1 MiB) and handles strings spanning chunk boundaries cleanly for both **ASCII** and **UTF-16LE** (even and odd byte alignments), preserving exact byte offsets.
- **Validated Indicator Detection**:
  - `urls`: HTTP and HTTPS URLs.
  - `ips`: IPv4 and optional IPv6 addresses validated via Python's `ipaddress` module (rejecting invalid octets like `999.999.999.999`).
  - `paths`: Linux paths, Windows paths, UNC shares, and relative paths (excluding URL path fragments).
  - `emails`, `domains`, `registry`, `extensions`, `config_keys`.
- **Single-Pass Filtering**: Combines indicator type filters, multiple `--include` / `--exclude` regular expressions, `--ignore-case`, `--unique` deduplication (preserving first-seen offset and occurrence count), and `--sort offset|alpha`.
- **Multiple Output Formats**: Terminal report, JSON, this is where we  RFC 4180 CSV, and plain text.
- **Offline & Hardened**: Never executes inspected binaries, avoids uncontrolled memory allocation via `max_length` and `max_results`, and refuses symlinks by default.

## Installation

Requires **Python 3.10+** and has **zero external runtime dependencies**.

```bash
pip install --no-build-isolation -e .

# Or run directly without installing
PYTHONPATH=src python3 -m strings_filter --help
```

## Usage Examples

```bash
# Extract all ASCII and UTF-16LE strings
strings-filter suspicious.bin

# Filter specific indicator types
strings-filter suspicious.bin --type urls
strings-filter suspicious.bin --type ips
strings-filter suspicious.bin --type paths --show-offsets

# Combine multiple types and regex filters
strings-filter suspicious.bin --type urls,ips --exclude "localhost|127\.0\.0\.1" --unique

# Select encoding and string length bounds
strings-filter suspicious.bin --encoding utf16le --min-length 8

# Serialize to JSON, CSV, or plain text
strings-filter suspicious.bin --format json
strings-filter suspicious.bin --format csv --output indicators.csv
strings-filter suspicious.bin --format text --show-offsets

# Recursive directory scan
strings-filter ./samples --recursive

# Version
strings-filter --version
```

## Performance Considerations

- Files are read **once** in 1 MiB streaming chunks regardless of how many indicator detectors or regex filters are enabled.
- Strings longer than `--max-length` (default `4096`) are bounded in memory during streaming rather than buffering arbitrarily long printable runs.
- Large files (`>= 10 MiB` by default) emit progress updates to `stderr` unless `--quiet` is set.
- UTF-16LE extraction checks both even and odd byte alignments using vectorized byte-step slicing and regex matching.

## Known Limitations

- **ASCII-Range UTF-16LE**: The UTF-16LE extractor targets printable Latin/ASCII code points (`0x0020..0x007E`) encoded as 2-byte little-endian pairs (`xx 00`); non-Latin Unicode UTF-16LE strings and UTF-16BE are not extracted.
- **Static Text Only**: Compressed, packed, or XOR/AES-obfuscated payloads must be unpacked/decoded prior to running `strings-filter`.
- **Result Cap**: Matching more than `max_results` (default `500,000`) entries in a single file triggers a safety limit (`ResourceLimitError`, exit code `3`) unless filters or `--min-length` are narrowed.
