"""Safe, streaming binary file reader and recursive file discovery."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Iterator

from strings_filter.config import FilterConfig
from strings_filter.errors import InputPathError, ResourceLimitError


def validate_file_path(path: Path, config: FilterConfig) -> Path:
    """Validate that path exists, obeys symlink policy, is a regular file, and fits size bounds."""
    if not path.exists():
        raise InputPathError(f"File does not exist: {path}")
    if path.is_symlink() and not config.follow_symlinks:
        raise InputPathError(
            f"Refusing to follow symlink (use --follow-symlinks to allow): {path}"
        )
    if not path.is_file():
        raise InputPathError(f"Path is not a regular file: {path}")

    try:
        file_size = path.stat().st_size
    except PermissionError as exc:
        raise InputPathError(f"Permission denied accessing {path}: {exc}") from exc
    except OSError as exc:
        raise InputPathError(f"Cannot stat {path}: {exc}") from exc

    if file_size > config.max_file_bytes:
        raise ResourceLimitError(
            f"File size ({file_size} bytes) exceeds max_file_bytes ({config.max_file_bytes} bytes): {path}"
        )
    return path


def iter_file_chunks(
    path: Path,
    chunk_size: int,
    progress_callback: Callable[[int, int], None] | None = None,
) -> Iterator[tuple[int, bytes]]:
    """Yield ``(byte_offset, chunk_bytes)`` pairs sequentially without loading the whole file."""
    try:
        total_size = path.stat().st_size
        offset = 0
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                yield offset, chunk
                offset += len(chunk)
                if progress_callback is not None:
                    progress_callback(offset, total_size)
    except PermissionError as exc:
        raise InputPathError(f"Permission denied reading {path}: {exc}") from exc
    except OSError as exc:
        raise InputPathError(f"I/O error reading {path}: {exc}") from exc


def discover_target_files(
    target: Path, recursive: bool, follow_symlinks: bool = False
) -> list[Path]:
    """Discover regular files from a file path or directory."""
    if not target.exists():
        raise InputPathError(f"Target path does not exist: {target}")
    if target.is_symlink() and not follow_symlinks:
        raise InputPathError(
            f"Refusing to follow symlink target (use --follow-symlinks to allow): {target}"
        )
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise InputPathError(f"Target is neither a regular file nor directory: {target}")

    discovered: list[Path] = []
    if recursive:
        for root, dirs, files in os.walk(target, followlinks=follow_symlinks):
            dirs.sort()
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.is_symlink() and not follow_symlinks:
                    continue
                if fpath.is_file():
                    discovered.append(fpath)
    else:
        for entry in sorted(target.iterdir()):
            if entry.is_symlink() and not follow_symlinks:
                continue
            if entry.is_file():
                discovered.append(entry)

    if not discovered:
        raise InputPathError(f"No files found in directory: {target}")
    return discovered
