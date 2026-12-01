# Changelog

## [0.1.0] - 2026-11-27

### Added
- Initial release of `strings-filter`.
- Streaming ASCII and even/odd-aligned UTF-16LE extraction with exact byte offsets and chunk-boundary continuity.
- Independent indicator detectors for HTTP/HTTPS URLs, `ipaddress`-validated IPv4/IPv6 addresses, Linux/Windows/UNC/relative paths, emails, domains, registry keys, file extensions, and config keys.
- Single-pass filtering (`--type`, `--include`, `--exclude`, `--ignore-case`, `--unique`, `--sort`), recursive directory scanning, and progress reporting for large files.
- Terminal, JSON, CSV, and plain text serializers.
- Unit and integration test suite covering offsets, chunk boundaries, large/empty/random files, and invalid regexes.
