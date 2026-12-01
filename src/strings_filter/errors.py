"""Explicit exceptions and exit codes for strings-filter."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """CLI exit codes."""

    SUCCESS = 0
    RUNTIME_ERROR = 1
    USAGE_OR_INPUT_ERROR = 2
    SECURITY_LIMIT_ERROR = 3
    PARTIAL_BATCH_FAILURE = 4


class StringsFilterError(Exception):
    """Base exception for all strings-filter errors."""

    exit_code: ExitCode = ExitCode.RUNTIME_ERROR


class ConfigError(StringsFilterError):
    """Raised when configuration loading or validation fails."""

    exit_code = ExitCode.USAGE_OR_INPUT_ERROR


class InputPathError(StringsFilterError):
    """Raised when an input path does not exist, is unreadable, or violates symlink policy."""

    exit_code = ExitCode.USAGE_OR_INPUT_ERROR


class InvalidRegexError(StringsFilterError):
    """Raised when a user-supplied include/exclude regular expression fails to compile."""

    exit_code = ExitCode.USAGE_OR_INPUT_ERROR


class ResourceLimitError(StringsFilterError):
    """Raised when input size or matched string count exceeds configured safety bounds."""

    exit_code = ExitCode.SECURITY_LIMIT_ERROR
