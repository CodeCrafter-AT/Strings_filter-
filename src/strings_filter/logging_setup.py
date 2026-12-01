"""Logging setup for strings-filter."""

from __future__ import annotations

import logging
import sys

LOGGER_NAME = "strings_filter"


def configure_logging(level: str = "WARNING") -> logging.Logger:
    """Configure stderr logging without adding duplicate handlers."""
    logger = logging.getLogger(LOGGER_NAME)
    numeric = getattr(logging, level.upper(), logging.WARNING)
    logger.setLevel(numeric)
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        logger.addHandler(handler)

    for handler in logger.handlers:
        handler.setLevel(numeric)
    return logger


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
