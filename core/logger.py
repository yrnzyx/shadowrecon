"""Logging utility for ShadowRecon OSINT."""

from __future__ import annotations

import logging
from pathlib import Path
from config import LOGS_DIR


def get_logger(name: str = "shadowrecon", log_file: Path | None = None) -> logging.Logger:
    """Create and return a configured logger with file and stream handlers."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    target_file = log_file or (LOGS_DIR / "shadowrecon.log")
    target_file.parent.mkdir(parents=True, exist_ok=True)

    file_handler = logging.FileHandler(target_file, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger
