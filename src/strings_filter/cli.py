"""Command-line interface for strings-filter."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from strings_filter import __version__
from strings_filter.config import FilterConfig, VALID_ENCODINGS, load_config
from strings_filter.errors import ExitCode, StringsFilterError
from strings_filter.file_reader import discover_target_files
from strings_filter.filtering import FilterCriteria, VALID_SORT_MODES, scan_and_filter_file
from strings_filter.indicators import ALL_INDICATOR_TYPES
from strings_filter.logging_setup import configure_logging, get_logger
from strings_filter.models import FileScanResult
from strings_filter.serializers import serialize_results

logger = get_logger("cli")


def build_parser() -> argparse.ArgumentParser:
    """Build the strings-filter CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="strings-filter",
        description=(
            "Offline streaming binary string extractor (ASCII & UTF-16LE) with validated "
            "indicator detection (URLs, IPs, paths, emails, domains, registry, config keys)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  strings-filter suspicious.bin\n"
            "  strings-filter suspicious.bin --type urls\n"
            "  strings-filter suspicious.bin --type ips\n"
            "  strings-filter suspicious.bin --type paths --show-offsets\n"
            "  strings-filter suspicious.bin --encoding utf16le --min-length 8\n"
            "  strings-filter suspicious.bin --format json --output strings.json\n"
            "  strings-filter ./samples --recursive\n"
            "  strings-filter --version\n"
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        help="Path to a binary file or directory (with --recursive).",
    )
    parser.add_argument(
        "-t",
        "--type",
        dest="types",
        action="append",
        default=[],
        help=(
            f"Filter by indicator type ({', '.join(ALL_INDICATOR_TYPES)}, or comma-separated). "
            "May be specified multiple times."
        ),
    )
    parser.add_argument(
        "-e",
        "--encoding",
        choices=VALID_ENCODINGS,
        default=None,
        help="String encoding to extract: ascii, utf16le, or both (default: both).",
    )
    parser.add_argument(
        "-n",
        "--min-length",
        type=int,
        default=None,
        help="Minimum printable string length in characters (default: 4).",
    )
    parser.add_argument(
        "--max-length",
        type=int,
        default=None,
        help="Maximum extracted string length in characters (default: 4096).",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="REGEX",
        help="Only keep strings matching this regular expression (repeatable).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="REGEX",
        help="Exclude strings matching this regular expression (repeatable).",
    )
    parser.add_argument(
        "-i",
        "--ignore-case",
        action="store_true",
        help="Case-insensitive regex matching, deduplication, and alphabetical sorting.",
    )
    parser.add_argument(
        "-u",
        "--unique",
        action="store_true",
        help="Remove duplicate strings while preserving first-seen offset and count.",
    )
    parser.add_argument(
        "--sort",
        choices=VALID_SORT_MODES,
        default="offset",
        help="Sort results by byte 'offset' (default) or 'alpha'.",
    )
    parser.add_argument(
        "--show-offsets",
        action="store_true",
        help="Include decimal and hex byte offsets in terminal and plain text output.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "csv", "text"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write serialized output to file instead of stdout.",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively scan directories.",
    )
    parser.add_argument(
        "--no-ipv6",
        action="store_true",
        help="Disable IPv6 detection inside the 'ips' indicator detector.",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=None,
        help="Streaming read chunk size in bytes (default: 1048576).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to TOML or JSON configuration file.",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Allow following symbolic links.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress output on stderr.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging on stderr.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning an ExitCode integer."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.target is None:
        parser.print_help()
        return int(ExitCode.USAGE_OR_INPUT_ERROR)

    try:
        cfg: FilterConfig = load_config(args.config)
        if args.encoding is not None:
            cfg.encoding = args.encoding
        if args.min_length is not None:
            cfg.min_length = args.min_length
        if args.max_length is not None:
            cfg.max_length = args.max_length
        if args.chunk_size is not None:
            cfg.chunk_size = args.chunk_size
        if args.follow_symlinks:
            cfg.follow_symlinks = True
        if args.no_ipv6:
            cfg.include_ipv6 = False
        if args.verbose:
            cfg.log_level = "DEBUG"
        elif args.quiet:
            cfg.log_level = "ERROR"
        cfg.validate()
        configure_logging(cfg.log_level)

        selected_types: set[str] = set()
        for raw_t in args.types:
            for part in raw_t.split(","):
                cleaned = part.strip().lower()
                if cleaned:
                    selected_types.add(cleaned)

        criteria = FilterCriteria(
            indicator_types=selected_types,
            include_patterns=list(args.include),
            exclude_patterns=list(args.exclude),
            ignore_case=args.ignore_case,
            deduplicate=args.unique,
            sort_by=args.sort,
        )
        criteria.validate_and_compile()

        target: Path = args.target
        is_batch = target.is_dir()
        files = discover_target_files(
            target, recursive=args.recursive, follow_symlinks=cfg.follow_symlinks
        )

        results: list[FileScanResult] = []
        failures: list[dict[str, str]] = []

        for fpath in files:
            progress_cb = None
            if not args.quiet and fpath.is_file() and fpath.stat().st_size >= cfg.progress_threshold_bytes:
                progress_cb = _make_progress_printer(fpath.name)
            try:
                results.append(scan_and_filter_file(fpath, cfg, criteria, progress_callback=progress_cb))
                if progress_cb is not None:
                    print("", file=sys.stderr)
            except StringsFilterError as exc:
                if not is_batch:
                    raise
                logger.warning("Failed scanning %s: %s", fpath, exc)
                failures.append({"file": str(fpath), "error": str(exc)})

        rendered = serialize_results(
            results=results,
            failures=failures,
            fmt=args.format,
            show_offsets=args.show_offsets,
            is_batch=is_batch,
        )
        _write_output(rendered, args.output)

        if failures and not results:
            return int(ExitCode.RUNTIME_ERROR)
        if failures:
            return int(ExitCode.PARTIAL_BATCH_FAILURE)
        return int(ExitCode.SUCCESS)

    except StringsFilterError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return int(exc.exit_code)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return int(ExitCode.RUNTIME_ERROR)
    except Exception as exc:  # pragma: no cover - defensive boundary
        logger.exception("Unexpected error")
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return int(ExitCode.RUNTIME_ERROR)


def _make_progress_printer(file_name: str):
    last_pct = [-1]

    def _cb(done: int, total: int) -> None:
        if total <= 0:
            return
        pct = int((done * 100) / total)
        if pct >= last_pct[0] + 10 or done == total:
            last_pct[0] = pct
            print(f"\rScanning {file_name}: {pct}% ({done}/{total} bytes)", end="", file=sys.stderr)

    return _cb


def _write_output(content: str, output_path: Path | None) -> None:
    if output_path is None:
        print(content)
        return
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(content + ("\n" if content and not content.endswith("\n") else ""), encoding="utf-8")
