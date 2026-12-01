"""Configuration management for strings-filter."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from strings_filter.errors import ConfigError

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

VALID_ENCODINGS = ("ascii", "utf16le", "both")


@dataclass
class FilterConfig:
    """Extraction, filtering, performance, and security bounds configuration."""

    min_length: int = 4
    max_length: int = 4096
    encoding: str = "both"
    chunk_size: int = 1024 * 1024  # 1 MiB streaming chunks
    max_file_bytes: int = 4 * 1024 * 1024 * 1024  # 4 GiB safety cap
    max_results: int = 500_000
    progress_threshold_bytes: int = 10 * 1024 * 1024  # 10 MiB
    follow_symlinks: bool = False
    include_ipv6: bool = True
    log_level: str = "WARNING"

    def validate(self) -> None:
        if not isinstance(self.min_length, int) or self.min_length < 1:
            raise ConfigError(f"min_length must be >= 1, got {self.min_length!r}")
        if not isinstance(self.max_length, int) or self.max_length < self.min_length:
            raise ConfigError(
                f"max_length ({self.max_length!r}) must be >= min_length ({self.min_length!r})"
            )
        if self.encoding.lower() not in VALID_ENCODINGS:
            raise ConfigError(
                f"Invalid encoding {self.encoding!r}; expected one of {VALID_ENCODINGS}"
            )
        self.encoding = self.encoding.lower()

        if not isinstance(self.chunk_size, int) or self.chunk_size < 64:
            raise ConfigError(f"chunk_size must be >= 64 bytes, got {self.chunk_size!r}")
        if not isinstance(self.max_file_bytes, int) or self.max_file_bytes <= 0:
            raise ConfigError(f"max_file_bytes must be > 0, got {self.max_file_bytes!r}")
        if not isinstance(self.max_results, int) or self.max_results <= 0:
            raise ConfigError(f"max_results must be > 0, got {self.max_results!r}")
        if self.log_level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            raise ConfigError(f"Invalid log_level {self.log_level!r}")
        self.log_level = self.log_level.upper()


def load_config(config_path: Path | None = None) -> FilterConfig:
    """Load optional TOML or JSON configuration and validate bounds."""
    cfg = FilterConfig()
    if config_path is None:
        cfg.validate()
        return cfg

    resolved = config_path.expanduser()
    if not resolved.is_file():
        raise ConfigError(f"Configuration file does not exist: {config_path}")

    raw = resolved.read_bytes()
    suffix = resolved.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(raw.decode("utf-8"))
        elif suffix == ".toml":
            if tomllib is None:
                raise ConfigError("TOML config requires Python 3.11+ tomllib")
            data = tomllib.loads(raw.decode("utf-8"))
        else:
            raise ConfigError(f"Unsupported config file extension {suffix!r}; use .toml or .json")
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"Failed to parse config file {config_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError("Configuration root must be a mapping/object")
    section: dict[str, Any] = data.get("strings_filter", data)
    if not isinstance(section, dict):
        raise ConfigError("'strings_filter' config section must be a mapping/object")

    allowed = {
        "min_length",
        "max_length",
        "encoding",
        "chunk_size",
        "max_file_bytes",
        "max_results",
        "progress_threshold_bytes",
        "follow_symlinks",
        "include_ipv6",
        "log_level",
    }
    for key, val in section.items():
        if key not in allowed:
            raise ConfigError(f"Unknown configuration option: {key!r}")
        setattr(cfg, key, val)

    cfg.validate()
    return cfg
