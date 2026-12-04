"""Minimal structlog setup: console or JSON output depending on the environment."""
from __future__ import annotations

import logging
import sys

import structlog

from backend import log_buffer
from backend.config import settings

_CONFIGURED = False


def setup_logging() -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=level)

    # Second source for the error buffer: everything that does NOT go through
    # structlog, i.e. uvicorn errors and tracebacks raised inside FastAPI. Without
    # this, the log view would hide exactly the cases where something really blew up.
    handler = log_buffer.BufferHandler(level=logging.WARNING)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logging.getLogger().addHandler(handler)
    # uvicorn doesnt pass its errors on to the root logger, so hook in there directly
    log_buffer.attach_uvicorn()

    renderer = (
        structlog.processors.JSONRenderer()
        if settings.log_format == "json"
        else structlog.dev.ConsoleRenderer()
    )
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            # Taps the event before rendering: afterwards the entry is just a
            # string and the individual fields could no longer be inspected.
            log_buffer.structlog_processor,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )
    _CONFIGURED = True


class _NamedLogger:
    """Builds the real logger on first use instead of at import.

    modules grab their logger at import time, and ``.bind()`` builds the real logger
    right then with whatever config is active, which was structlog's own default
    without the tap for the error buffer. thats why Settings > Logs stayed empty even
    though the journal was full of warnings. damn.

    The obvious fix, calling setup_logging() inside get_logger(), is wrong for us:
    serve.py imports settings_store (which grabs a logger) BEFORE load_and_apply(), so
    the stored log_level / log_format from the admin backend would be ignored.
    """

    __slots__ = ("_name", "_real")

    def __init__(self, name: str) -> None:
        self._name = name
        self._real = None

    def _logger(self):
        real = self._real
        if real is None:
            # The name is bound explicitly: ``PrintLoggerFactory`` does not record it
            # anywhere, so the error buffer would end up without an origin.
            real = structlog.get_logger(self._name).bind(logger=self._name)
            if _CONFIGURED:
                # only keep it once the real config is in, before that it stays lazy
                self._real = real
        return real

    def __getattr__(self, attr: str):
        return getattr(self._logger(), attr)


def get_logger(name: str = "app") -> structlog.stdlib.BoundLogger:
    return _NamedLogger(name)  # type: ignore[return-value]
