# Security Policy

## Defensive Guarantees

- **Offline Execution**: `strings-filter` performs zero network lookups (no DNS queries, HTTP requests, or external uploads).
- **Zero Execution**: Scanned binaries are opened read-only (`"rb"`) and never executed.
- **Memory & Result Bounds**: Enforces `max_length` per extracted string run, `max_file_bytes` (default 4 GiB), and `max_results` (default 500,000) to prevent uncontrolled memory growth on pathological files.
- **Symlink Safety**: Symbolic links are refused by default (`follow_symlinks=False`) during both single-file and recursive directory scans.
- **Regex Error Isolation**: Malformed regular expressions fail immediately during startup validation (`InvalidRegexError`, exit code `2`) rather than mid-scan.
