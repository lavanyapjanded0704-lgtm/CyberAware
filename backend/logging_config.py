from __future__ import annotations

import logging
import os

from flask import Flask


def configure_app_logging(app: Flask) -> None:
    level_name = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    level = logging.getLevelName(level_name)
    if not isinstance(level, int):
        raise RuntimeError("LOG_LEVEL must be a standard logging level name.")

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    app.logger.setLevel(level)
    for handler in app.logger.handlers:
        handler.setFormatter(formatter)
