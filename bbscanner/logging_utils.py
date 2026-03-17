from __future__ import annotations

import logging
import sys
from typing import Dict

from colorama import Fore, Style, init

init(autoreset=True)


class ColorFormatter(logging.Formatter):
    COLORS: Dict[int, str] = {
        logging.DEBUG: Fore.CYAN,
        logging.INFO: Fore.GREEN,
        logging.WARNING: Fore.YELLOW,
        logging.ERROR: Fore.RED,
        logging.CRITICAL: Fore.MAGENTA,
    }

    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelno, "")
        prefix = f"{color}[{record.levelname}]"
        name_parts = record.name.split(".")
        domain_tag = f" [{name_parts[-1]}]" if len(name_parts) > 1 else ""
        message = super().format(record)
        return f"{prefix}{domain_tag}{Style.RESET_ALL} {message}"


def setup_logger(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("bbscanner")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    handler.setFormatter(ColorFormatter("%(message)s"))
    logger.addHandler(handler)

    return logger
